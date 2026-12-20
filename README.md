# gias

VPN-подписка → встроенный sing-box: туннель, маршрутизация «сервис → страна», российские сайты
напрямую, kill switch, окно управления. Linux, Windows, macOS.

sing-box встроен в программу (модуль Go, версия зафиксирована — сейчас 1.14.9): обновления системы
его не ломают. Одна служба `gias` держит туннель, kill switch, обновления подписки и интерфейс;
окно — Tauri 2 (встроенный в систему веб-движок). Ключ API sing-box есть только у службы: окно,
командная строка и уведомления обращаются к ней по ключу доступа.

## Устройство

```
gias daemon  (служба, права администратора)
 ├─ встроенный sing-box: туннель, маршрутизация, API на 127.0.0.1:9090
 ├─ kill switch: nftables / WFP / pf
 ├─ обновление подписки каждые 6 часов, проверка реальных стран выхода
 ├─ слежение за группами («нет связи» после двух неудачных замеров подряд)
 └─ веб-API и страница на 127.0.0.1:7777 (страница встроена в программу)
        ▲
        │ ключ доступа → одноразовый код → сессия
        ├─ gias-app (окно Tauri)
        ├─ gias status / update / retest / conns / recover (командная строка)
        └─ gias watch (уведомления на рабочем столе)
```

| Папка | Что там |
|---|---|
| `cmd/gias` | командная строка |
| `internal/core` | встроенный sing-box: запуск, проверка конфига, временные экземпляры для проверки серверов, сборка `.srs` |
| `internal/gias` | подписка, сборка конфига, обновление, служба, веб-API |
| `internal/platform` | что на каждой системе своё: папки, kill switch, HWID, служба, уведомления |
| `web` | страница интерфейса (встраивается при сборке) |
| `desktop` | окно на Tauri 2 |
| `dist/linux` | systemd-юниты, ярлык окна, установщик |

## Сборка

Нужны **Go 1.27.3+** (`go.mod`) и git, make. sing-box скачивается как модуль Go.

```bash
make linux      # build/linux-amd64/gias
make windows    # build/windows-amd64/gias.exe
make darwin     # build/darwin-{arm64,amd64}/gias
make vet
```

Окно (Tauri) — нужны Rust (https://rustup.rs) и, на Linux, `webkit2gtk-4.1`:

```bash
cd desktop && cargo build --release                       # target/release/gias-app
cargo install tauri-cli --version "^2" --locked           # один раз
cargo tauri build      # установочные пакеты (deb/rpm/AppImage, exe, dmg) — в target/release/bundle
```

### macOS из исходников

Один раз — инструменты (Homebrew не нужен):

1. **git, make, компилятор** — инструменты командной строки Apple. macOS сама предлагает их
   установить при первом вызове `git` или `make`; заранее — `xcode-select --install`. Проверка:
   `xcode-select -p` показывает путь.
2. **Go** — установщик `.pkg` с https://go.dev/dl/ (`darwin-arm64` — Apple Silicon, `darwin-amd64` —
   Intel). Проверка в новом окне Терминала: `go version`.
3. **Rust** — `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`, затем
   `source "$HOME/.cargo/env"`.
4. **tauri-cli** — `cargo install tauri-cli --version "^2" --locked` (5–10 минут).

Сборка и установка:

```bash
git clone https://github.com/ryuzaki003/gias.git && cd gias
make darwin                                     # служба; копия кладётся и в окно
sudo build/darwin-arm64/gias service install    # Intel: build/darwin-amd64/gias
cd desktop && cargo tauri build                 # окно: target/release/bundle/dmg/*.dmg
```

Из `.dmg` перетащить gias в «Программы» (старое — «Заменить»; если занято — сначала значок gias
в меню-баре → «Выйти»). Собранное на своём Mac запускается без `xattr`. Копия gias.app остаётся
и в `desktop/target/release/bundle/macos` — поэтому в Launchpad два gias; лишнюю можно удалить
или добавить `desktop/target` в исключения Spotlight.

Обновление: `git pull && make darwin && sudo build/darwin-arm64/gias service install` — страница
окна встроена в службу, так что этого достаточно; `cargo tauri build` и замена gias.app — только
если менялась папка `desktop/`. Если окно новее службы, оно само предложит обновить службу.

## Готовые сборки

[GitHub Releases](https://github.com/ryuzaki003/gias/releases): архив для Linux, установщик для
Windows, образы для macOS — Go и Rust не нужны. Релиз собирается сам на тег `v*`
(`.github/workflows/build.yml`). Linux из архива:

```bash
tar xf gias-*-linux-amd64.tar.gz && sudo gias-*-linux-amd64/install.sh
```

## Установка на Linux

```bash
make linux
(cd desktop && cargo build --release)
sudo dist/linux/install.sh
sudo gias setup <ссылка на подписку>      # при первой установке
```

Повторный запуск `install.sh` обновляет gias: настройки, ключ доступа, копия подписки и списки
остаются. sing-box при этом перезапускается — связь пропадает на пару секунд.

HWID — `sha256("gias:" + /etc/machine-id)`, первые 16 знаков. Не меняйте соль и источник:
провайдер посчитает компьютер новым устройством.

Если что-то пошло не так: `sudo gias killswitch off` — интернет без VPN; `journalctl -u gias -n 50` — журнал.

## Windows и macOS

Окно Tauri собирается только на своей системе, поэтому сборка — на машинах GitHub:
`.github/workflows/build.yml` (вкладка Actions → build → Run workflow). Получаются установщик
`gias_0.3.3_x64-setup.exe` и образы `gias_0.3.3_aarch64.dmg` / `gias_0.3.3_x64.dmg`.
На своей машине: `make windows` (или `make darwin`), затем `cd desktop && cargo tauri build`.
Служба (`gias.exe` / `gias`) едет внутри установщика рядом с окном.

**Windows.** Установщик просит права администратора, ставит службу gias (автозапуск,
перезапуск при сбое) и выдаёт ключ доступа тому, кто устанавливает. Удаление через «Установка
и удаление программ» снимает kill switch и службу; настройки остаются в `%ProgramData%\gias`.
Команда `gias` — `C:\Program Files\gias\gias.exe`: установщик добавляет эту папку в системный
PATH, команда работает в новых окнах терминала (уже открытые её не увидят). В версиях до 0.3.3
папка в PATH не добавлялась — наберите полный путь: `& "C:\Program Files\gias\gias.exe" status`.

**macOS 13 Ventura и новее** (Apple Silicon — `aarch64.dmg`, Intel — `x64.dmg`). Перетащить gias.app в «Программы», открыть. Окно предложит «Установить службу» и
спросит пароль администратора: служба копируется в `/Library/Application Support/gias/bin`,
команда `gias` — в `/usr/local/bin`. Обновление приложения — та же кнопка в окне.

**Обе системы.**
- Подписка задаётся прямо на «Обзоре» при первом запуске. В «Настройках» можно добавить ещё подписки
  и свои серверы (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`…, а также AmneziaWG —
  профиль `.conf` целиком или ссылка `vpn://` из Amnezia): все они идут в общую группу
  «🌍 Все», а каждую подписку и свои серверы можно выбрать целью пары. Чьи списки провайдера
  использовать для российских сайтов — в «Маршрутизации».
- Цель пары «Напрямую, мимо VPN»: программы (например, игры — `dota2`, на Windows `dota2.exe`) идут
  без VPN, с настоящим IP и минимальной задержкой, остальное — как обычно (Telegram — через свою
  группу). Kill switch это пропускает: соединения открывает sing-box. Имя программы — как в
  квадратных скобках в `gias conns` (без имени пользователя в скобках). Если в одной паре указать
  и сервисы, и программы, сработает только их пересечение — программы лучше держать в своей паре.
- Окно живёт в трее (меню-баре): значок с меню «Открыть / Включить-выключить VPN / Выйти»,
  запускается при входе в систему, показывает уведомления (вместо `gias watch` на Linux).
  Закрытие окна прячет его; «Выйти» закрывает окно, служба и VPN продолжают работать.
- Без подписи Microsoft/Apple система предупредит при первом запуске:
  Windows — «Подробнее → Выполнить в любом случае»; macOS — `xattr -dr com.apple.quarantine /Applications/gias.app`
  или «Системные настройки → Конфиденциальность и безопасность → Всё равно открыть».

**Не проверено на настоящих Windows и macOS** — код собирается и проходит проверки, но не запускался.
Известное:

- **Windows:** kill switch — постоянные фильтры WFP (`internal/platform/wfp`, на основе кода
  WireGuard для Windows). Они остаются, если служба остановлена или упала, и после перезагрузки;
  с начала загрузки Windows, пока не запустилась служба фильтрации, сеть закрывают фильтры загрузки.
  Локальная сеть (принтеры, NAS) пропускается, как на Linux и macOS. Программы в парах указываются с `.exe`.

  **Если нет интернета, а окно gias не помогает.** Kill switch не исчезает сам: если служба
  gias не запускается или сломана, интернета не будет даже после перезагрузки. Снять его:
  терминал от имени администратора (Win+X → «Терминал (администратор)») →
  `gias killswitch off` (или `& "C:\Program Files\gias\gias.exe" killswitch off`). Это работает
  и без службы. Удаление gias через «Параметры → Приложения» тоже снимает kill switch; если снять
  его не удалось, удаление прерывается — чтобы не стереть программу, которой его снимают. Папка `%ProgramData%\gias` закрыта от обычных пользователей.
  Журнал службы — `%ProgramData%\gias\state\gias.log`.
- **macOS:** kill switch — pf, якорь `com.apple/gias`; остаётся в силе, даже если служба остановлена.
  Туннель называется `utun225`. Журнал службы — `/Library/Logs/gias.log`.

  **Kill switch на macOS не закрывает программы, работающие от root.** pf различает соединения
  только по пользователю и группе, а не по программе. Служба gias работает от root и ходит к
  VPN-серверам мимо туннеля, поэтому kill switch пропускает наружу всё, что открыто от root:
  системные службы macOS (обновления, проверка подписей и сертификатов, время) и любые команды
  через `sudo` (`sudo curl`, `sudo softwareupdate`…). Пока VPN работает, они идут через туннель,
  как все программы. Но если туннель упал или программа сама привязалась к Wi-Fi или проводу,
  они выходят напрямую, с настоящим IP, а не блокируются. Программы, запущенные от вашего
  пользователя (браузер, мессенджеры), это не касается: при сбое VPN kill switch их закрывает.
  DNS-запросы macOS к DNS-серверам из настроек сети тоже идут мимо туннеля: без этого не
  открывается ни один сайт.

  **DNS на macOS.** Системная служба DNS (mDNSResponder) отправляет запросы программ к DNS из
  настроек сети (обычно роутер, дальше провайдер) напрямую, мимо туннеля: сеть видит имена
  открываемых сайтов, а DNS из вкладки DNS gias действует только внутри sing-box. Настройка
  **«DNS через VPN»** («Обзор → Защита», или `gias dns on`; по умолчанию выключена) на время
  работы VPN направляет DNS системы на `127.0.0.1` (порт 53 там слушает sing-box): запросы
  отвечает sing-box по правилам gias. Если порт 53 занят другой программой, настройка не
  включится (сообщение в журнале). Подмена ставится во временные настройки сети (scutil, как у
  Tunnelblick) и снимается сама: при выключении VPN, «Входе в Wi-Fi», остановке службы и
  перезагрузке. Цена: имена, которые знает только роутер или рабочая сеть (`nas.home`,
  внутренние имена компании), не находятся; `.local` работает. Вернуть обычный DNS:
  кнопка в окне, `gias dns off`, без службы — `sudo gias dns off`, или перезагрузка.
  Пока не проверено на настоящем Mac.

## Удаление

**Linux** — из папки распакованного архива (если её уже нет — скачайте архив снова) или `dist/linux` в исходниках:
```bash
sudo ./install.sh --uninstall   # снять kill switch, удалить службы, программы, ярлык
sudo ./install.sh --purge       # то же и настройки, копию подписки, ключ доступа
```
Без `--purge` остаются `/etc/gias`, `/var/lib/gias`, `~/.config/gias` — переустановка подхватит их.

**Windows** — «Параметры → Приложения → gias → Удалить». Снимается kill switch, удаляются служба,
`C:\Program Files\gias`, ярлыки, папка gias из PATH. Остаются настройки и подписка (`%ProgramData%\gias`), ключ доступа
(`%AppData%\gias`) и запись автозапуска окна (ничего не запускает; убрать — «Диспетчер задач →
Автозагрузка»).

**macOS** — служба удаляется отдельно от приложения: служба работает из своей копии в
`/Library/Application Support/gias/bin`, поэтому gias.app в Корзине её не останавливает —
VPN и kill switch продолжат работать.
```bash
sudo gias service uninstall     # снять kill switch, удалить службу и команду gias
```
gias.app — в Корзину (до или после команды; перед этим удобно выйти из окна в меню-баре);
автозапуск окна — «Системные настройки → Основные → Объекты входа».
Настройки и подписка остаются в `/Library/Application Support/gias`; удалить всё:
`sudo rm -rf "/Library/Application Support/gias" ~/Library/Application\ Support/gias`.

**Везде:** устройство остаётся в подписке у провайдера. Если нужен свободный слот — удалите его в
боте или кабинете провайдера.

## Команды

| Команда | Что делает |
|---|---|
| `gias status [-s]` | состояние; `-s` — все серверы |
| `gias update [--no-probe] [--offline]` | обновить подписку и конфиг; `--offline` — из сохранённых копий |
| `gias retest` | перемерить серверы и выбрать самые быстрые |
| `gias conns [-r] [-w] [фильтр]` | открытые соединения: куда и через что |
| `gias recover [--wifi-login\|--protect]` | пропал интернет: что делать; вход в публичный Wi-Fi |
| `gias killswitch on\|off` | kill switch (запоминается) |
| `gias dns on\|off` | macOS: DNS системы через VPN (запоминается; `sudo gias dns off` — и без службы) |
| `gias on\|off` | включить / выключить VPN |
| `sudo gias setup <ссылка>` | добавить подписку |
| `sudo gias token --install-for USER` | ключ доступа пользователю |
| `gias watch` | уведомления на Linux (служба пользователя `gias-watch`) |
| `gias service install [--user ИМЯ]\|uninstall` | служба Windows / macOS (ставят установщик и окно) |

## Проверка без прав администратора

```bash
export GIAS_PREFIX=/tmp/gias-test GIAS_WEB_PORT=7778 GIAS_TOKEN_FILE=/tmp/gias-test/etc/gias/web-token
build/linux-amd64/gias update --no-probe
build/linux-amd64/gias daemon &
build/linux-amd64/gias status
```

В этом режиме конфиг собирается без туннеля, API sing-box и служебный прокси — на портах 19090 и
22080, чтобы не мешать работающему gias.

## Лицензии

Шрифт Unbounded — SIL OFL (`web/title-OFL.txt`). sing-box — GPL-3.0: программа со встроенным
sing-box распространяется на условиях GPL-3.0. Клиент AmneziaWG — библиотека
[amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) (MIT, © WireGuard LLC;
`licenses/amneziawg-go.txt`); kill switch для Windows (`internal/platform/wfp`) — переработанный
пакет `tunnel/firewall` из [WireGuard для Windows](https://git.zx2c4.com/wireguard-windows)
(MIT, © WireGuard LLC; `licenses/wireguard-windows.txt`); `internal/core/awg` — переработанная часть wireguard-endpoint
из sing-box (GPL-3.0-or-later, © nekohasekai).
Тексты лицензий лежат рядом с программой: в архиве для Linux и в папке `licenses`
установленного gias на Windows и macOS.
