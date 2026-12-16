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

Нужен Go 1.24+. sing-box скачивается как модуль Go.

```bash
make linux      # build/linux-amd64/gias
make windows    # build/windows-amd64/gias.exe
make darwin     # build/darwin-{arm64,amd64}/gias
make vet
```

Окно (нужны Rust и, на Linux, `webkit2gtk-4.1`):

```bash
cd desktop && cargo build --release          # target/release/gias-app
cargo install tauri-cli && cargo tauri build # установочные пакеты (deb/rpm/AppImage, msi, dmg)
```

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
`gias_0.3.1_x64-setup.exe` и образы `gias_0.3.1_aarch64.dmg` / `gias_0.3.1_x64.dmg`.
На своей машине: `make windows` (или `make darwin`), затем `cd desktop && cargo tauri build`.
Служба (`gias.exe` / `gias`) едет внутри установщика рядом с окном.

**Windows.** Установщик просит права администратора, ставит службу gias (автозапуск,
перезапуск при сбое) и выдаёт ключ доступа тому, кто устанавливает. Удаление через «Установка
и удаление программ» снимает kill switch и службу; настройки остаются в `%ProgramData%\gias`.
Команда `gias` — `C:\Program Files\gias\gias.exe` (в PATH не добавляется).

**macOS 13 Ventura и новее** (Apple Silicon — `aarch64.dmg`, Intel — `x64.dmg`). Перетащить gias.app в «Программы», открыть. Окно предложит «Установить службу» и
спросит пароль администратора: служба копируется в `/Library/Application Support/gias/bin`,
команда `gias` — в `/usr/local/bin`. Обновление приложения — та же кнопка в окне.

**Обе системы.**
- Подписка задаётся прямо на «Обзоре» при первом запуске. В «Настройках» можно добавить ещё подписки
  и свои серверы (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`…, а также AmneziaWG —
  профиль `.conf` целиком или ссылка `vpn://` из Amnezia): все они идут в общую группу
  «🌍 Все», а каждую подписку и свои серверы можно выбрать целью пары. Чьи списки провайдера
  использовать для российских сайтов — в «Маршрутизации».
- Окно живёт в трее (меню-баре): значок с меню «Открыть / Включить-выключить VPN / Выйти»,
  запускается при входе в систему, показывает уведомления (вместо `gias watch` на Linux).
  Закрытие окна прячет его; «Выйти» закрывает окно, служба и VPN продолжают работать.
- Без подписи Microsoft/Apple система предупредит при первом запуске:
  Windows — «Подробнее → Выполнить в любом случае»; macOS — `xattr -dr com.apple.quarantine /Applications/gias.app`
  или «Системные настройки → Конфиденциальность и безопасность → Всё равно открыть».

**Не проверено на настоящих Windows и macOS** — код собирается и проходит проверки, но не запускался.
Известное:

- **Windows:** kill switch — фильтры WFP (тот же пакет, что у WireGuard для Windows). Они живут,
  пока работает служба: если она упадёт, Windows перезапустит её через 2 секунды, но эти секунды
  трафик не закрыт. Локальная сеть kill switch'ем не пропускается (принтеры, NAS — через VPN недоступны).
  Программы в парах указываются с `.exe`. Папка `%ProgramData%\gias` закрыта от обычных пользователей.
  Журнал службы — `%ProgramData%\gias\state\gias.log`.
- **macOS:** kill switch — pf, якорь `com.apple/gias`; пропускает процессы root, а не только gias,
  и остаётся в силе, даже если служба остановлена. Туннель называется `utun225`.
  Журнал службы — `/Library/Logs/gias.log`.

## Удаление

**Linux** — из папки распакованного архива (если её уже нет — скачайте архив снова) или `dist/linux` в исходниках:
```bash
sudo ./install.sh --uninstall   # снять kill switch, удалить службы, программы, ярлык
sudo ./install.sh --purge       # то же и настройки, копию подписки, ключ доступа
```
Без `--purge` остаются `/etc/gias`, `/var/lib/gias`, `~/.config/gias` — переустановка подхватит их.

**Windows** — «Параметры → Приложения → gias → Удалить». Снимается kill switch, удаляются служба,
`C:\Program Files\gias`, ярлыки. Остаются настройки и подписка (`%ProgramData%\gias`), ключ доступа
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
`licenses/amneziawg-go.txt`); `internal/core/awg` — переработанная часть wireguard-endpoint
из sing-box (GPL-3.0-or-later, © nekohasekai).
Тексты лицензий лежат рядом с программой: в архиве для Linux и в папке `licenses`
установленного gias на Windows и macOS.
