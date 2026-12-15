package gias

import (
	"bytes"
	"encoding/json"
	"fmt"
	"gias/internal/platform"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func init() {
	if p, err := strconv.Atoi(os.Getenv("GIAS_WEB_PORT")); err == nil && p > 0 {
		WebPort = p // для тестов рядом с работающей службой
	}
}

// UserTokenPath — ключ доступа в профиле пользователя.
func UserTokenPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = filepath.Join(os.Getenv("HOME"), ".config")
	}
	return filepath.Join(dir, "gias", "token")
}

// Client — обращение к службе gias.
type Client struct {
	token string
	http  *http.Client
}

func NewClient() (*Client, error) {
	var tok []byte
	var err error
	for _, p := range []string{os.Getenv("GIAS_TOKEN_FILE"), UserTokenPath(), WebTokenPath} {
		if p == "" {
			continue
		}
		if tok, err = os.ReadFile(p); err == nil {
			break
		}
	}
	if err != nil {
		return nil, failf("нет ключа доступа к службе (%s). Выполните: %s", UserTokenPath(), platform.AsAdmin("gias token --install-for "+platform.UserVar))
	}
	return &Client{token: string(bytes.TrimSpace(tok)),
		http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}}, nil
}

func (c *Client) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(marshal(body))
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", WebPort, path), rd)
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Fail{"служба gias не отвечает — проверьте: " + platform.ServiceStatus}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return Fail{or(e.Error, resp.Status)}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *Client) Get(path string, out any) error        { return c.do("GET", path, nil, out) }
func (c *Client) Post(path string, body, out any) error { return c.do("POST", path, body, out) }
func (c *Client) Action(action string, out any) error {
	return c.Post("/api/action", map[string]string{"action": action}, out)
}
func (c *Client) Up() bool { return c.Get("/api/job", nil) == nil }

// Follow печатает вывод фоновой операции, пока она не закончится. Возвращает ошибку, если она упала.
func (c *Client) Follow(id int, print func(string)) error {
	shown := 0
	for {
		var r struct {
			Job *Job `json:"job"`
		}
		if err := c.Get("/api/job", &r); err != nil {
			return err
		}
		if r.Job == nil || r.Job.ID != id {
			return Fail{"операция потеряна"}
		}
		start := shown
		if start > len(r.Job.Lines) {
			start = len(r.Job.Lines)
		}
		for _, l := range r.Job.Lines[start:] {
			print(l)
		}
		shown = len(r.Job.Lines)
		if !r.Job.Running {
			if r.Job.RC != nil && *r.Job.RC != 0 {
				return Fail{"операция завершилась с ошибкой"}
			}
			return nil
		}
		time.Sleep(400 * time.Millisecond)
	}
}
