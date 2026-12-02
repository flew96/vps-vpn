#!/usr/bin/env bash
# Личный VPN: Xray-core, VLESS + Reality + xtls-rprx-vision.
# Управление:  vpn install | add <имя> | show <имя> | list | remove <имя>
#              | sni <домен> | status | update | uninstall
set -Eeuo pipefail
umask 077

# ---------------------------------------------------------------- настройки --
readonly SERVICE="xray-vpn"
readonly XRAY_BIN="/usr/local/bin/xray"
readonly ASSET_DIR="/usr/local/share/xray-vpn"
readonly CONF_DIR="/usr/local/etc/xray-vpn"
readonly CONF_FILE="${CONF_DIR}/config.json"
readonly STATE_DIR="${VPN_STATE_DIR:-/etc/xray-vpn}"
readonly STATE_FILE="${STATE_DIR}/server.env"
readonly CLIENTS_FILE="${STATE_DIR}/clients.tsv"
readonly UNIT_FILE="/etc/systemd/system/${SERVICE}.service"
readonly SYSCTL_FILE="/etc/sysctl.d/99-xray-vpn-bbr.conf"
readonly SELF_PATH="/usr/local/sbin/vpn"
readonly XRAY_USER="xray-vpn"
readonly DEFAULT_SNI="www.microsoft.com"
readonly DEFAULT_PORT="443"
readonly LOCK_FILE="/run/xray-vpn.lock"

# Значения из server.env (заполняются load_state).
PORT="" SNI="" PRIVATE_KEY="" PUBLIC_KEY="" SHORT_ID="" SERVER_ADDR="" UFW_RULE_ADDED="no"
TMP_DIR=""

# -------------------------------------------------------------- оформление --
if [[ -t 1 ]]; then
  C_RED=$'\e[31m' C_GRN=$'\e[32m' C_YEL=$'\e[33m' C_BLU=$'\e[36m' C_B=$'\e[1m' C_0=$'\e[0m'
else
  C_RED="" C_GRN="" C_YEL="" C_BLU="" C_B="" C_0=""
fi
info() { printf '%s==>%s %s\n' "$C_BLU" "$C_0" "$*"; }
ok()   { printf '%s[OK]%s %s\n' "$C_GRN" "$C_0" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YEL" "$C_0" "$*" >&2; }
die()  { printf '%s[ОШИБКА]%s %s\n' "$C_RED" "$C_0" "$*" >&2; exit 1; }

cleanup() { [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]] && rm -rf "$TMP_DIR"; return 0; }
trap cleanup EXIT
trap 'die "Команда завершилась с ошибкой (строка $LINENO). Ничего страшного: запустите скрипт ещё раз или пришлите этот вывод."' ERR

usage() {
  cat <<EOF
${C_B}Личный VPN (Xray VLESS + Reality)${C_0}

Использование: vpn <команда> [параметры]

  install [--sni ДОМЕН] [--addr IP] [--yes]
                 установить или переустановить (ключи и клиенты сохраняются)
  add <имя>      добавить устройство/человека и показать ссылку с QR-кодом
  show <имя>     показать ссылку vless:// и QR-код
  list           список клиентов
  remove <имя>   удалить клиента
  sni <домен>    сменить сайт для маскировки (SNI)
  port <номер>   сменить порт (по умолчанию 443)
  status         состояние сервиса
  update         обновить Xray до последней версии
  uninstall      полностью удалить VPN

Имя клиента: латинские буквы, цифры, «-» и «_», до 32 символов.
EOF
}

# ------------------------------------------------------------ проверки ------
need_root() { [[ $EUID -eq 0 ]] || die "Запустите от root (например: sudo bash vpn.sh ...)."; }

take_lock() {
  exec 9>"$LOCK_FILE"
  flock -n 9 || die "Скрипт уже выполняется в другом окне. Дождитесь его завершения."
}

check_os() {
  [[ -r /etc/os-release ]] || die "Не удалось определить систему."
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" && "${ID:-}" != "debian" ]]; then
    warn "Скрипт проверялся на Ubuntu, у вас ${PRETTY_NAME:-неизвестная система}. Продолжаю."
  fi
  command -v systemctl >/dev/null || die "Нужен systemd."
}

xray_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "64" ;;
    aarch64|arm64) echo "arm64-v8a" ;;
    *) die "Архитектура $(uname -m) не поддерживается этим скриптом." ;;
  esac
}

install_packages() {
  local pkgs=(curl unzip jq qrencode openssl ca-certificates iproute2 util-linux) missing=() p
  for p in "${pkgs[@]}"; do
    dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p")
  done
  if ((${#missing[@]})); then
    info "Устанавливаю пакеты: ${missing[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "${missing[@]}" >/dev/null
  fi
  ok "Нужные пакеты установлены."
}

valid_name() { [[ "$1" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; }
valid_domain() { [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; }

# Проверка сайта для маскировки: TLS 1.3 + HTTP/2, доступен с этого сервера.
check_sni() {
  local domain="$1" httpv
  info "Проверяю, что ${domain} доступен с сервера по TLS 1.3 и HTTP/2..."
  httpv=$(curl -sS -o /dev/null --max-time 15 --tlsv1.3 --http2 \
            -w '%{http_version}' "https://${domain}/" 2>/dev/null) || httpv=""
  if [[ -z "$httpv" || "$httpv" == "0" ]]; then
    warn "${domain} не отвечает по TLS 1.3 (или недоступен с сервера)."
    return 1
  fi
  if [[ "$httpv" != "2" && "$httpv" != "3" ]]; then
    warn "${domain} отвечает, но без HTTP/2 (версия: ${httpv})."
    return 1
  fi
  if ! openssl s_client -connect "${domain}:443" -servername "$domain" -tls1_3 \
        -groups X25519 </dev/null 2>/dev/null | grep -q 'TLSv1.3'; then
    warn "${domain} не согласует TLS 1.3 с X25519."
    return 1
  fi
  ok "${domain}: TLS 1.3 и HTTP/2 работают."
}

is_private_ipv4() {
  [[ "$1" =~ ^(10\.|127\.|192\.168\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]
}

detect_addr() {
  local ip=""
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}') || true
  if [[ -z "$ip" ]] || is_private_ipv4 "$ip"; then
    ip=$(curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null \
         || curl -4 -fsS --max-time 10 https://ifconfig.me 2>/dev/null || true)
  fi
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  echo "$ip"
}

port_busy_by_other() {
  # Есть ли на порту слушатель, который не является нашим xray.
  local out
  out=$(ss -Hltnp "sport = :$1" 2>/dev/null || true)
  [[ -n "$out" ]] && ! grep -q '"xray"' <<<"$out"
}

# ------------------------------------------------------------ состояние -----
load_state() {
  [[ -r "$STATE_FILE" ]] || return 1
  local k v
  while IFS='=' read -r k v; do
    case "$k" in
      PORT) PORT="$v" ;; SNI) SNI="$v" ;; PRIVATE_KEY) PRIVATE_KEY="$v" ;;
      PUBLIC_KEY) PUBLIC_KEY="$v" ;; SHORT_ID) SHORT_ID="$v" ;;
      SERVER_ADDR) SERVER_ADDR="$v" ;; UFW_RULE_ADDED) UFW_RULE_ADDED="$v" ;;
    esac
  done <"$STATE_FILE"
  [[ -n "$PRIVATE_KEY" && -n "$PUBLIC_KEY" && -n "$SHORT_ID" && -n "$SNI" ]]
}

save_state() {
  install -d -m 700 "$STATE_DIR"
  local tmp="${STATE_FILE}.tmp"
  cat >"$tmp" <<EOF
PORT=${PORT}
SNI=${SNI}
PRIVATE_KEY=${PRIVATE_KEY}
PUBLIC_KEY=${PUBLIC_KEY}
SHORT_ID=${SHORT_ID}
SERVER_ADDR=${SERVER_ADDR}
UFW_RULE_ADDED=${UFW_RULE_ADDED}
EOF
  chmod 600 "$tmp"
  mv -f "$tmp" "$STATE_FILE"
}

require_installed() {
  load_state || die "VPN ещё не установлен. Сначала выполните: vpn install"
  [[ -x "$XRAY_BIN" ]] || die "Не найден ${XRAY_BIN}. Выполните: vpn install"
  touch "$CLIENTS_FILE"
}

client_uuid() { awk -F'\t' -v n="$1" '$1==n {print $2; exit}' "$CLIENTS_FILE"; }

# ----------------------------------------------------------- ключи ----------
# Разбор вывода `xray x25519`. Старый формат: "Private key: ..." / "Public key: ...".
# Новый формат: "PrivateKey: ..." / "Password: ..." (+ "Hash32: ...").
parse_x25519() {
  local out="$1" want="$2"
  case "$want" in
    private) grep -iE '^[[:space:]]*private[[:space:]_-]*key' <<<"$out" ;;
    public)  grep -iE '^[[:space:]]*(public[[:space:]_-]*key|password)' <<<"$out" ;;
  esac | head -n1 | sed -E 's/^[^:]*:[[:space:]]*//; s/[[:space:]]+$//'
}

gen_keys() {
  local out
  out=$("$XRAY_BIN" x25519) || die "Не удалось выполнить xray x25519."
  PRIVATE_KEY=$(parse_x25519 "$out" private)
  PUBLIC_KEY=$(parse_x25519 "$out" public)
  [[ "$PRIVATE_KEY" =~ ^[A-Za-z0-9_-]{43}$ && "$PUBLIC_KEY" =~ ^[A-Za-z0-9_-]{43}$ ]] \
    || die "Не удалось разобрать вывод xray x25519:"$'\n'"$out"
  SHORT_ID=$(openssl rand -hex 8)
}

new_uuid() { cat /proc/sys/kernel/random/uuid; }

# ---------------------------------------------------------- конфигурация ----
build_config() {
  # Печатает config.json по текущему состоянию и списку клиентов.
  local clients
  clients=$(jq -Rn '[inputs | select(length>0) | split("\t")
                     | {id: .[1], email: .[0], flow: "xtls-rprx-vision"}]' <"$CLIENTS_FILE")
  jq -n \
    --argjson port "$PORT" \
    --arg sni "$SNI" \
    --arg pk "$PRIVATE_KEY" \
    --arg sid "$SHORT_ID" \
    --argjson clients "$clients" '
{
  log: {loglevel: "warning", access: "none"},
  inbounds: [{
    tag: "vless-reality",
    port: $port,
    protocol: "vless",
    settings: {clients: $clients, decryption: "none"},
    streamSettings: {
      network: "tcp",
      security: "reality",
      realitySettings: {
        show: false,
        dest: ($sni + ":443"),
        xver: 0,
        serverNames: [$sni],
        privateKey: $pk,
        shortIds: [$sid]
      }
    },
    sniffing: {enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true}
  }],
  outbounds: [
    {tag: "direct", protocol: "freedom"},
    {tag: "block", protocol: "blackhole"}
  ],
  routing: {
    domainStrategy: "IPIfNonMatch",
    rules: [
      {type: "field", ip: ["geoip:private"], outboundTag: "block"},
      {type: "field", protocol: ["bittorrent"], outboundTag: "block"}
    ]
  },
  policy: {levels: {"0": {handshake: 4, connIdle: 300}}}
}'
}

# Собрать конфигурацию, проверить `xray run -test` и только потом записать.
# Возвращает 1 при ошибке (старая конфигурация остаётся), вызывающий решает, что делать.
apply_config() {
  local tmp
  install -d -m 750 "$CONF_DIR" || return 1
  chown root:"$XRAY_USER" "$CONF_DIR" || return 1
  tmp=$(mktemp "${CONF_DIR}/.config.XXXXXX.json") || return 1
  if ! build_config >"$tmp"; then
    rm -f "$tmp"; warn "Не удалось собрать конфигурацию."; return 1
  fi
  if ! XRAY_LOCATION_ASSET="$ASSET_DIR" "$XRAY_BIN" run -test -config "$tmp" >"${tmp}.log" 2>&1; then
    cat "${tmp}.log" >&2
    rm -f "$tmp" "${tmp}.log"
    warn "Xray отклонил новую конфигурацию, старая оставлена без изменений."
    return 1
  fi
  rm -f "${tmp}.log"
  if ! { chown root:"$XRAY_USER" "$tmp" && chmod 640 "$tmp" && mv -f "$tmp" "$CONF_FILE"; }; then
    rm -f "$tmp"; return 1
  fi
  ok "Конфигурация проверена (xray run -test) и записана."
}

restart_service() {
  systemctl restart "$SERVICE"
  sleep 2
  if ! systemctl is-active --quiet "$SERVICE"; then
    journalctl -u "$SERVICE" -n 30 --no-pager >&2 || true
    die "Сервис ${SERVICE} не запустился. Журнал выше."
  fi
  ok "Сервис ${SERVICE} работает."
}

# ---------------------------------------------------------- установка Xray --
latest_version() {
  local url
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' --max-time 30 \
          https://github.com/XTLS/Xray-core/releases/latest) || return 1
  url="${url##*/}"
  [[ "$url" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || return 1
  echo "$url"
}

installed_version() {
  [[ -x "$XRAY_BIN" ]] || return 0
  "$XRAY_BIN" version 2>/dev/null | awk 'NR==1{print "v"$2}'
}

# Скачать релиз, проверить SHA-256 и распаковать во временную папку ($XRAY_SRC).
XRAY_SRC=""
download_xray() {
  local ver="$1" arch base zip dgst want got
  arch=$(xray_arch)
  base="https://github.com/XTLS/Xray-core/releases/download/${ver}/Xray-linux-${arch}.zip"
  TMP_DIR=$(mktemp -d)
  zip="${TMP_DIR}/xray.zip"; dgst="${TMP_DIR}/xray.zip.dgst"
  info "Скачиваю Xray ${ver}..."
  curl -fsSL --retry 3 --max-time 300 -o "$zip" "$base" || die "Не удалось скачать ${base}"
  curl -fsSL --retry 3 --max-time 60 -o "$dgst" "${base}.dgst" || die "Не удалось скачать контрольную сумму."
  want=$(awk -F'= *' '/^SHA2-256=/{print $2; exit}' "$dgst" | tr -d '[:space:]')
  got=$(sha256sum "$zip" | awk '{print $1}')
  [[ -n "$want" && "$want" == "$got" ]] || die "Контрольная сумма архива не совпала. Установка прервана."
  unzip -q -o "$zip" -d "${TMP_DIR}/x"
  [[ -f "${TMP_DIR}/x/xray" ]] || die "В архиве нет файла xray."
  XRAY_SRC="${TMP_DIR}/x"
}

place_xray() {
  local src="$1"
  install -m 755 "${src}/xray" "${XRAY_BIN}.new"
  mv -f "${XRAY_BIN}.new" "$XRAY_BIN"
  install -d -m 755 "$ASSET_DIR"
  local f
  for f in geoip.dat geosite.dat; do
    [[ -f "${src}/${f}" ]] && install -m 644 "${src}/${f}" "${ASSET_DIR}/${f}"
  done
  [[ -f "${ASSET_DIR}/geoip.dat" ]] || die "Не найден geoip.dat (нужен для блокировки приватных сетей)."
}

ensure_user() {
  if ! id "$XRAY_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$XRAY_USER"
  fi
}

write_unit() {
  local tmp="${UNIT_FILE}.tmp"
  cat >"$tmp" <<EOF
[Unit]
Description=Personal VPN (Xray VLESS + Reality)
Documentation=https://github.com/XTLS/Xray-core
After=network-online.target
Wants=network-online.target

[Service]
User=${XRAY_USER}
Group=${XRAY_USER}
Environment=XRAY_LOCATION_ASSET=${ASSET_DIR}
ExecStart=${XRAY_BIN} run -config ${CONF_FILE}
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LimitNOFILE=1048576
MemoryMax=1G

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$tmp"
  if [[ -f "$UNIT_FILE" ]] && cmp -s "$tmp" "$UNIT_FILE"; then
    rm -f "$tmp"
  else
    mv -f "$tmp" "$UNIT_FILE"
    systemctl daemon-reload
  fi
}

enable_bbr() {
  modprobe tcp_bbr 2>/dev/null || true
  printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' >"$SYSCTL_FILE"
  chmod 644 "$SYSCTL_FILE"
  sysctl -q -p "$SYSCTL_FILE" >/dev/null 2>&1 || true
  if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" == "bbr" ]]; then
    ok "BBR включён."
  else
    warn "BBR включить не удалось (ядро хостера может его не поддерживать). VPN будет работать и без него."
  fi
}

open_firewall() {
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    if ufw status | grep -qE "^${PORT}/tcp[[:space:]]+ALLOW"; then
      ok "ufw: порт ${PORT}/tcp уже открыт."
    else
      ufw allow "${PORT}/tcp" comment 'xray-vpn' >/dev/null
      UFW_RULE_ADDED="yes"
      ok "ufw: открыт порт ${PORT}/tcp."
    fi
  else
    info "ufw не активен — порт открывать не нужно (сам ufw не включаю)."
  fi
}

check_time() {
  if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" != "yes" ]]; then
    warn "Часы сервера, похоже, не синхронизированы. Если клиенты не подключатся, выполните: timedatectl set-ntp true"
  fi
}

install_self() {
  local me
  me=$(readlink -f "${BASH_SOURCE[0]}")
  if [[ "$me" != "$SELF_PATH" ]]; then
    install -m 755 "$me" "$SELF_PATH"
    ok "Команда управления установлена: ${C_B}vpn${C_0}"
  fi
}

ask() {
  # ask "вопрос" "по умолчанию" -> ответ в stdout
  local q="$1" def="$2" ans=""
  if [[ -t 0 ]]; then
    read -r -p "$q [$def]: " ans || true
  fi
  echo "${ans:-$def}"
}

# -------------------------------------------------------------- команды -----
cmd_install() {
  local opt_sni="" opt_addr="" yes="no"
  while (($#)); do
    case "$1" in
      --sni) opt_sni="${2:-}"; shift 2 ;;
      --addr) opt_addr="${2:-}"; shift 2 ;;
      --yes|-y) yes="yes"; shift ;;
      *) die "Неизвестный параметр: $1" ;;
    esac
  done

  check_os
  install_packages

  local fresh="yes"
  if load_state; then
    fresh="no"
    info "Найдена прежняя установка: ключи и клиенты будут сохранены."
  fi
  PORT="${PORT:-$DEFAULT_PORT}"

  if port_busy_by_other "$PORT"; then
    ss -Hltnp "sport = :$PORT" >&2 || true
    die "Порт ${PORT} уже занят другой программой (см. выше). Освободите его и повторите."
  fi

  # Сайт для маскировки.
  local sni="${opt_sni:-${SNI:-}}"
  if [[ -z "$opt_sni" && "$yes" != "yes" ]]; then
    sni=$(ask "Сайт для маскировки (SNI)" "${sni:-$DEFAULT_SNI}")
  fi
  sni="${sni:-$DEFAULT_SNI}"
  valid_domain "$sni" || die "«${sni}» не похоже на доменное имя."
  check_sni "$sni" || die "Выберите другой сайт: vpn install --sni ДОМЕН (например www.microsoft.com, www.apple.com, dl.google.com)."
  SNI="$sni"

  # Адрес сервера для ссылок.
  if [[ -n "$opt_addr" ]]; then SERVER_ADDR="$opt_addr"
  elif [[ -z "$SERVER_ADDR" ]]; then
    SERVER_ADDR=$(detect_addr) || die "Не удалось определить внешний IPv4. Укажите его вручную: vpn install --addr ВАШ_IP"
  fi
  ok "Адрес сервера для ссылок: ${SERVER_ADDR}"

  ensure_user

  local cur latest
  cur=$(installed_version)
  if [[ -z "$cur" || ! -f "${ASSET_DIR}/geoip.dat" ]]; then
    latest=$(latest_version) || die "Не удалось узнать последнюю версию Xray (нет доступа к github.com?)."
    download_xray "$latest"
    place_xray "$XRAY_SRC"
    ok "Xray ${latest} установлен."
  else
    ok "Xray ${cur} уже установлен (обновление: vpn update)."
  fi

  if [[ "$fresh" == "yes" ]]; then
    gen_keys
    info "Сгенерированы новые ключи x25519 и shortId."
  fi

  install -d -m 700 "$STATE_DIR"
  touch "$CLIENTS_FILE"; chmod 600 "$CLIENTS_FILE"
  if [[ ! -s "$CLIENTS_FILE" ]]; then
    printf '%s\t%s\n' "client1" "$(new_uuid)" >>"$CLIENTS_FILE"
  fi

  open_firewall
  save_state
  apply_config || die "Установка прервана: конфигурация не прошла проверку."
  write_unit
  systemctl enable "$SERVICE" >/dev/null 2>&1
  restart_service
  enable_bbr
  check_time
  install_self

  echo
  ok "${C_B}VPN установлен.${C_0}"
  local first
  first=$(awk -F'\t' 'NF{print $1; exit}' "$CLIENTS_FILE")
  show_client "$first"
  print_clients_help
  echo "Дальше: ${C_B}vpn add phone${C_0} — отдельный ключ для каждого устройства; ${C_B}vpn${C_0} — список команд."
}

cmd_add() {
  local name="${1:-}"
  [[ -n "$name" ]] || die "Укажите имя: vpn add <имя>"
  valid_name "$name" || die "Имя может содержать только латинские буквы, цифры, «-» и «_» (до 32 символов)."
  require_installed
  if [[ -n "$(client_uuid "$name")" ]]; then
    warn "Клиент «${name}» уже есть, показываю его ссылку."
  else
    cp -p "$CLIENTS_FILE" "${CLIENTS_FILE}.bak"
    printf '%s\t%s\n' "$name" "$(new_uuid)" >>"$CLIENTS_FILE"
    if ! apply_config; then
      mv -f "${CLIENTS_FILE}.bak" "$CLIENTS_FILE"
      die "Клиент не добавлен."
    fi
    rm -f "${CLIENTS_FILE}.bak"
    restart_service
    ok "Клиент «${name}» добавлен."
  fi
  show_client "$name"
}

client_link() {
  local name="$1" uuid host
  uuid=$(client_uuid "$name")
  host="$SERVER_ADDR"
  [[ "$host" == *:* ]] && host="[${host}]"
  printf 'vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s\n' \
    "$uuid" "$host" "$PORT" "$SNI" "$PUBLIC_KEY" "$SHORT_ID" "$name"
}

show_client() {
  local name="$1" link
  [[ -n "$(client_uuid "$name")" ]] || die "Клиент «${name}» не найден. Список: vpn list"
  link=$(client_link "$name")
  echo
  echo "${C_B}Клиент: ${name}${C_0}"
  qrencode -t ansiutf8 -m 2 "$link"
  echo "Ссылка (скопируйте целиком и импортируйте в приложение из буфера обмена):"
  echo
  echo "$link"
  echo
}

cmd_show() {
  local name="${1:-}"
  [[ -n "$name" ]] || die "Укажите имя: vpn show <имя> (список: vpn list)"
  require_installed
  show_client "$name"
}

cmd_list() {
  require_installed
  if [[ ! -s "$CLIENTS_FILE" ]]; then
    echo "Клиентов нет. Добавить: vpn add <имя>"; return 0
  fi
  echo "${C_B}Клиенты:${C_0}"
  awk -F'\t' 'NF{printf "  %-32s %s\n", $1, $2}' "$CLIENTS_FILE"
}

cmd_remove() {
  local name="${1:-}"
  [[ -n "$name" ]] || die "Укажите имя: vpn remove <имя>"
  require_installed
  [[ -n "$(client_uuid "$name")" ]] || die "Клиент «${name}» не найден."
  if [[ $(grep -c . "$CLIENTS_FILE") -le 1 ]]; then
    warn "Это последний клиент: после удаления подключиться не сможет никто."
  fi
  cp -p "$CLIENTS_FILE" "${CLIENTS_FILE}.bak"
  awk -F'\t' -v n="$name" '$1!=n' "${CLIENTS_FILE}.bak" >"$CLIENTS_FILE"
  if ! apply_config; then
    mv -f "${CLIENTS_FILE}.bak" "$CLIENTS_FILE"
    die "Клиент не удалён."
  fi
  rm -f "${CLIENTS_FILE}.bak"
  restart_service
  ok "Клиент «${name}» удалён, его ссылка больше не работает."
}

cmd_sni() {
  local sni="${1:-}"
  [[ -n "$sni" ]] || die "Укажите домен: vpn sni www.example.com"
  valid_domain "$sni" || die "«${sni}» не похоже на доменное имя."
  require_installed
  check_sni "$sni" || die "Сайт не подходит, SNI не изменён."
  local old="$SNI"
  SNI="$sni"
  if ! apply_config; then SNI="$old"; die "SNI не изменён."; fi
  save_state
  restart_service
  ok "SNI изменён на ${sni}. ${C_B}Ссылки изменились${C_0} — заново импортируйте их на устройствах (vpn show <имя>)."
}

cmd_port() {
  local port="${1:-}"
  if ! [[ "$port" =~ ^[0-9]{1,5}$ ]] || ((port < 1 || port > 65535)); then
    die "Укажите порт числом: vpn port 8443"
  fi
  require_installed
  if [[ "$port" == "$PORT" ]]; then ok "Порт и так ${port}."; return 0; fi
  if port_busy_by_other "$port"; then
    ss -Hltnp "sport = :$port" >&2 || true
    die "Порт ${port} занят другой программой (см. выше). Выберите другой."
  fi
  local old="$PORT"
  PORT="$port"
  if ! apply_config; then PORT="$old"; die "Порт не изменён."; fi
  if [[ "$UFW_RULE_ADDED" == "yes" ]] && command -v ufw >/dev/null; then
    ufw delete allow "${old}/tcp" >/dev/null 2>&1 || true
    UFW_RULE_ADDED="no"
  fi
  open_firewall
  save_state
  restart_service
  ok "Порт изменён: ${old} -> ${port}. ${C_B}Ссылки изменились${C_0} — заново импортируйте их на устройствах (vpn show <имя>)."
}

cmd_status() {
  require_installed
  echo "Версия Xray: $(installed_version)"
  echo "Адрес:       ${SERVER_ADDR}:${PORT}"
  echo "SNI:         ${SNI}"
  echo "Клиентов:    $(grep -c . "$CLIENTS_FILE" || true)"
  echo "BBR:         $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?')"
  echo
  systemctl --no-pager status "$SERVICE" | head -n 5 || true
}

cmd_update() {
  require_installed
  local cur latest
  cur=$(installed_version)
  latest=$(latest_version) || die "Не удалось узнать последнюю версию Xray."
  if [[ "$cur" == "$latest" ]]; then
    ok "Уже установлена последняя версия ${cur}."
  else
    info "Обновляю Xray: ${cur:-нет} -> ${latest}"
    download_xray "$latest"
    cp -p "$XRAY_BIN" "${XRAY_BIN}.old"
    place_xray "$XRAY_SRC"
    if ! apply_config; then
      mv -f "${XRAY_BIN}.old" "$XRAY_BIN"
      die "Новая версия не принимает конфигурацию — вернул старую ${cur}."
    fi
    rm -f "${XRAY_BIN}.old"
    restart_service
    ok "Xray обновлён до ${latest}."
  fi
  install_self
}

cmd_uninstall() {
  load_state || true
  echo "Будут удалены Xray, его настройки, ключи и все клиенты. Ссылки перестанут работать."
  local ans=""
  if [[ -t 0 ]]; then read -r -p "Точно удалить? Введите yes: " ans || true; fi
  [[ "$ans" == "yes" ]] || die "Отменено."
  systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
  rm -f "$UNIT_FILE"
  systemctl daemon-reload
  if [[ "$UFW_RULE_ADDED" == "yes" ]] && command -v ufw >/dev/null; then
    ufw delete allow "${PORT:-$DEFAULT_PORT}/tcp" >/dev/null 2>&1 || true
    ok "Правило ufw для порта ${PORT:-$DEFAULT_PORT}/tcp удалено."
  fi
  rm -rf "$CONF_DIR" "$STATE_DIR" "$ASSET_DIR"
  rm -f "$XRAY_BIN" "$SYSCTL_FILE"
  if id "$XRAY_USER" >/dev/null 2>&1; then userdel "$XRAY_USER" 2>/dev/null || true; fi
  ok "VPN удалён. BBR останется включённым до перезагрузки (он ничему не мешает)."
  if [[ -f "$SELF_PATH" ]]; then
    rm -f "$SELF_PATH"
    ok "Команда vpn удалена."
  fi
}

print_clients_help() {
  cat <<EOF
${C_B}Приложения для подключения${C_0} (добавьте ссылку из буфера обмена или отсканируйте QR):
  iOS:            Streisand, v2RayTun или Happ
  Android:        v2rayNG, Hiddify или Happ
  Windows/macOS:  Hiddify, v2rayN или Happ
EOF
}

# --------------------------------------------------------------- запуск -----
main() {
  local cmd="${1:-}"
  [[ $# -gt 0 ]] && shift
  case "$cmd" in
    ""|-h|--help|help) usage; exit 0 ;;
  esac
  need_root
  take_lock
  case "$cmd" in
    install)   cmd_install "$@" ;;
    add)       cmd_add "$@" ;;
    show)      cmd_show "$@" ;;
    list|ls)   cmd_list ;;
    remove|rm|del) cmd_remove "$@" ;;
    sni)       cmd_sni "$@" ;;
    port)      cmd_port "$@" ;;
    status)    cmd_status ;;
    update)    cmd_update ;;
    uninstall) cmd_uninstall ;;
    *) usage; die "Неизвестная команда: ${cmd}" ;;
  esac
}

if [[ "${VPN_SH_SOURCED:-0}" != "1" ]]; then
  main "$@"
fi
