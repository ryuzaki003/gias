#!/bin/bash
# Установка / обновление / удаление gias (Linux, systemd + nftables).
#   из архива с GitHub Releases:  tar xf gias-*-linux-amd64.tar.gz && sudo gias-*/install.sh
#   из исходников:  make linux && (cd desktop && cargo build --release) && sudo dist/linux/install.sh
#   sudo dist/linux/install.sh --uninstall       удалить; настройки и кеш остаются
#   sudo dist/linux/install.sh --purge           удалить всё, включая настройки и ключ доступа
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [[ -f $HERE/gias.service && -x $HERE/gias ]]; then
    # распакованный архив: всё лежит рядом
    DIST=$HERE BIN=$HERE/gias APP=$HERE/gias-app SVG=$HERE/gias.svg OFL=$HERE/title-OFL.txt
else
    # исходники
    ROOT=$(cd "$HERE/../.." && pwd)
    DIST="$ROOT/dist/linux" BIN="$ROOT/build/linux-amd64/gias" APP="$ROOT/desktop/target/release/gias-app"
    SVG="$ROOT/web/gias.svg" OFL="$ROOT/web/title-OFL.txt"
fi

[[ $EUID -eq 0 ]] || { echo "запустите через sudo"; exit 1; }
USR=${SUDO_USER:-}
[[ $USR == root ]] && USR=""
user_ctl() { [[ -n $USR ]] && systemctl --user -M "$USR@" "$@" 2>/dev/null || true; }

# ------------------------------------------------------------------ удаление
if [[ ${1:-} == --uninstall || ${1:-} == --purge ]]; then
    user_ctl disable --now gias-watch.service
    # сторож мог быть включён и у других пользователей (или удаляют из root-сессии, без sudo):
    # убрать их ссылки автозапуска, иначе они останутся указывать на удалённый юнит
    getent passwd | cut -d: -f6 | sort -u | while read -r home; do
        [[ -d $home/.config/systemd/user ]] || continue
        find "$home/.config/systemd/user" -maxdepth 2 -name gias-watch.service -type l -delete 2>/dev/null || true
    done
    systemctl disable --now gias.service gias-killswitch.service 2>/dev/null || true
    nft delete table inet gias_killswitch 2>/dev/null || true   # сначала kill switch — чтобы не остаться без сети
    rm -f /etc/systemd/system/gias.service /etc/systemd/system/gias-killswitch.service \
          /etc/systemd/user/gias-watch.service /usr/local/bin/gias /usr/local/bin/gias-app \
          /usr/share/applications/gias-app.desktop /usr/share/icons/hicolor/scalable/apps/gias.svg
    rm -rf /usr/share/licenses/gias
    if [[ $1 == --purge ]]; then
        rm -rf /etc/gias /var/lib/gias
        [[ -n $USR ]] && rm -rf "$(getent passwd "$USR" | cut -d: -f6)/.config/gias"
    fi
    systemctl daemon-reload
    update-desktop-database -q /usr/share/applications 2>/dev/null || true
    echo "gias удалён, kill switch снят. Трафик идёт без VPN."
    [[ $1 == --purge ]] || echo "Настройки и кеш оставлены в /etc/gias и /var/lib/gias. Удалить всё: --purge"
    echo "Устройство этой машины осталось в подписке — удалите его у провайдера, если нужен слот."
    exit 0
fi

# ------------------------------------------------------------------ установка
[[ -x $BIN ]] || { echo "нет $BIN — сначала соберите службу: make linux"; exit 1; }
[[ -x $APP ]] || { echo "нет $APP — сначала соберите окно: cd desktop && cargo build --release"; exit 1; }
command -v nft >/dev/null || { echo "не найдено: nft (пакет nftables)"; exit 1; }
"$BIN" version

install -Dm755 "$BIN" /usr/local/bin/gias
install -Dm755 "$APP" /usr/local/bin/gias-app
# на Wayland значок окна берётся из ярлыка с именем app_id окна, а это имя программы: gias-app
rm -f /usr/share/applications/gias.desktop
install -Dm644 "$DIST/gias-app.desktop" /usr/share/applications/gias-app.desktop
install -Dm644 "$SVG" /usr/share/icons/hicolor/scalable/apps/gias.svg
install -Dm644 "$OFL" /usr/share/licenses/gias/title-OFL.txt
install -Dm644 "$DIST/gias.service" /etc/systemd/system/gias.service
install -Dm644 "$DIST/gias-killswitch.service" /etc/systemd/system/gias-killswitch.service
install -Dm644 "$DIST/gias-watch.service" /etc/systemd/user/gias-watch.service
install -d -m755 /etc/gias /var/lib/gias /var/lib/gias/rules
systemctl daemon-reload

# ---- ключ доступа к службе (тот же, что был, если был)
if [[ -n $USR ]]; then
    gias token --install-for "$USR"
else
    gias token >/dev/null
    echo "ключ доступа создан; запишите его пользователю: sudo gias token --install-for ИМЯ"
    echo "уведомления о сбоях: этот пользователь включает их сам — systemctl --user enable --now gias-watch"
fi

systemctl enable gias.service gias-killswitch.service >/dev/null 2>&1
# сторож — тому, кому выдан ключ: без ключа он не подключится к службе
user_ctl daemon-reload
user_ctl enable gias-watch.service

if [[ ! -f /etc/gias/settings.json ]]; then
    systemctl restart gias.service
    # сторож — когда служба уже отвечает: иначе первым замером он поднимет ложное «gias не отвечает»
    for _ in $(seq 30); do gias status >/dev/null 2>&1 && break; sleep 0.5; done
    user_ctl start gias-watch.service
    echo
    echo "Установлено. Дальше: sudo gias setup <ссылка на подписку>"
    exit 0
fi

# ---- конфига нет (переустановка после --uninstall) — собрать из сохранённых копий, без интернета
if [[ ! -f /var/lib/gias/sing-box.json ]]; then
    systemctl stop gias.service 2>/dev/null || true
    echo "→ собираю конфиг из сохранённых копий подписки и списков"
    gias update --offline || { echo "⚠ конфиг не собрался — подробности выше"; exit 1; }
fi

systemctl restart gias.service
ok=""
for _ in $(seq 30); do
    if ip link show gias0 >/dev/null 2>&1 && gias status >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.5
done
if [[ -z $ok ]]; then
    echo "⚠ sing-box не поднял туннель: journalctl -u gias -n 50"
    echo "  Интернет без VPN: sudo gias killswitch off"
    exit 1
fi
echo "✓ sing-box работает, туннель gias0 поднят"

user_ctl restart gias-watch.service   # служба уже отвечает — сторож не поднимет ложную тревогу
update-desktop-database -q /usr/share/applications 2>/dev/null || true
[[ -n $USR ]] && sudo -u "$USR" kbuildsycoca6 >/dev/null 2>&1 || true   # KDE: меню и значки окон сразу
gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true

echo
echo "Готово. Окно: меню приложений → gias. Состояние: gias status"
