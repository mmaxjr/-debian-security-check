#!/bin/bash
#
# debian-security-check.sh
# Auditoria de seguranca (somente leitura) para servidores Debian/Ubuntu.
#
# Uso:
#   sudo bash debian-security-check.sh              # roda tudo e mostra na tela
#   sudo bash debian-security-check.sh --report FILE # tambem grava relatorio em FILE
#   sudo bash debian-security-check.sh --no-color    # saida sem cores (bom para logs)
#
# O script apenas le configuracoes e status do sistema. Nao instala,
# nao altera nem reinicia nenhum servico.

set -u

REPORT_FILE=""
USE_COLOR=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --report) REPORT_FILE="${2:-}"; shift 2 ;;
    --no-color) USE_COLOR=0; shift ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^#//'
      exit 0
      ;;
    *) echo "opcao desconhecida: $1"; exit 1 ;;
  esac
done

if [ -n "$REPORT_FILE" ]; then
  exec > >(tee "$REPORT_FILE") 2>&1
fi

if [ "$USE_COLOR" -eq 1 ] && [ -t 1 ]; then
  C_OK="\033[32m"
  C_WARN="\033[33m"
  C_FAIL="\033[31m"
  C_TITLE="\033[1;36m"
  C_RESET="\033[0m"
else
  C_OK=""
  C_WARN=""
  C_FAIL=""
  C_TITLE=""
  C_RESET=""
fi

PASS=0
WARN=0
FAIL=0

ok()   { echo -e "  ${C_OK}[OK]${C_RESET}   $1"; PASS=$((PASS+1)); }
warn() { echo -e "  ${C_WARN}[WARN]${C_RESET} $1"; WARN=$((WARN+1)); }
fail() { echo -e "  ${C_FAIL}[FAIL]${C_RESET} $1"; FAIL=$((FAIL+1)); }
section() { echo -e "\n${C_TITLE}== $1 ==${C_RESET}"; }

IS_ROOT=0
if [ "$EUID" -eq 0 ]; then IS_ROOT=1; fi

echo "=================================================="
echo " Debian / Ubuntu Security Check"
echo " Host: $(hostname)   Data: $(date "+%Y-%m-%d %H:%M:%S")"
echo " Kernel: $(uname -r)"
echo "=================================================="
if [ "$IS_ROOT" -eq 0 ]; then
  warn "rodando sem root: alguns checks (shadow, sudoers, portas) ficam incompletos. Use sudo."
fi

section "Atualizacoes de pacotes"
if command -v apt >/dev/null 2>&1; then
  UPGRADABLE=$(apt list --upgradable 2>/dev/null | grep -vc "^Listing")
  SEC_UPDATES=$(apt list --upgradable 2>/dev/null | grep -ic security)
  if [ "$SEC_UPDATES" -gt 0 ] 2>/dev/null; then
    fail "$SEC_UPDATES pacotes com update de seguranca pendente."
  else
    ok "nenhum update de seguranca pendente (rode apt update antes para garantir cache atual)."
  fi
  echo "  total de pacotes atualizaveis: $UPGRADABLE"
else
  warn "apt nao encontrado, pulando checagem de atualizacoes."
fi

if dpkg -l 2>/dev/null | grep -q unattended-upgrades; then
  ok "unattended-upgrades instalado (patches de seguranca aplicados automaticamente)."
else
  warn "unattended-upgrades nao instalado. Updates de seguranca dependem de acao manual."
fi

section "SSH"
SSHD_CONFIG="/etc/ssh/sshd_config"
if [ -f "$SSHD_CONFIG" ]; then
  if grep -qEi "^\s*PermitRootLogin\s+(yes|without-password)" "$SSHD_CONFIG"; then
    fail "PermitRootLogin permite login root direto (verifique $SSHD_CONFIG)."
  else
    ok "login root via SSH esta restrito."
  fi

  if grep -qEi "^\s*PasswordAuthentication\s+yes" "$SSHD_CONFIG"; then
    warn "autenticacao por senha habilitada. Prefira somente chaves SSH."
  else
    ok "autenticacao por senha desabilitada ou nao definida explicitamente."
  fi

  PORT=$(grep -Ei "^\s*Port\s+[0-9]+" "$SSHD_CONFIG" | awk "{print \$2}")
  if [ -n "$PORT" ]; then
    echo "  porta configurada: $PORT"
  else
    echo "  porta configurada: 22 padrao"
  fi

  if grep -qEi "^\s*Protocol\s+1" "$SSHD_CONFIG"; then
    fail "protocolo SSH v1 habilitado obsoleto e inseguro."
  fi
else
  warn "sshd_config nao encontrado. SSH pode nao estar instalado."
fi

section "Firewall e protecao contra brute force"
if command -v ufw >/dev/null 2>&1; then
  UFW_STATUS=$(ufw status 2>/dev/null | head -1)
  if echo "$UFW_STATUS" | grep -qi "active"; then
    ok "ufw ativo: $UFW_STATUS"
  else
    fail "ufw instalado mas inativo."
  fi
elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q .; then
  ok "nftables com regras carregadas."
elif command -v iptables >/dev/null 2>&1 && [ "$(iptables -L 2>/dev/null | wc -l)" -gt 8 ]; then
  ok "iptables com regras customizadas detectadas."
else
  fail "nenhum firewall ativo detectado ufw nftables ou iptables."
fi

if systemctl is-active --quiet fail2ban 2>/dev/null; then
  ok "fail2ban ativo."
else
  warn "fail2ban nao esta rodando. Considere instalar para mitigar brute force em SSH e outros servicos."
fi

section "Usuarios e contas"
ROOT_UIDS=$(awk -F: "\$3 == 0 {print \$1}" /etc/passwd | tr "\n" " ")
ROOT_COUNT=$(echo "$ROOT_UIDS" | wc -w)
if [ "$ROOT_COUNT" -gt 1 ]; then
  fail "mais de uma conta com UID 0 root: $ROOT_UIDS"
else
  ok "somente root possui UID 0."
fi

if [ "$IS_ROOT" -eq 1 ] && [ -r /etc/shadow ]; then
  EMPTY_PW=$(awk -F: "(\$2 == \"\") {print \$1}" /etc/shadow)
  if [ -n "$EMPTY_PW" ]; then
    fail "contas com senha vazia: $EMPTY_PW"
  else
    ok "nenhuma conta com senha vazia."
  fi

  NOEXP=$(awk -F: "(\$5 == \"\" || \$5 == \"99999\") {print \$1}" /etc/shadow | wc -l)
  echo "  contas sem expiracao de senha configurada: $NOEXP"
else
  warn "sem acesso a etc shadow rode com sudo para checar senhas vazias e expiracao."
fi

SUDOERS_NOPASSWD=$(grep -rE "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -vc "^#")
if [ "$SUDOERS_NOPASSWD" -gt 0 ]; then
  warn "$SUDOERS_NOPASSWD regras NOPASSWD em sudoers confirme se e intencional."
else
  ok "nenhuma regra NOPASSWD encontrada em sudoers."
fi

section "Rede e portas abertas"
if command -v ss >/dev/null 2>&1; then
  echo "  portas TCP UDP em escuta:"
  ss -tulnp 2>/dev/null | awk "NR>1 {print \"   \",\$1,\$5}" | sort -u
else
  warn "comando ss nao encontrado pulando checagem de portas."
fi

section "Permissoes de arquivos sensiveis"
for f in /etc/passwd /etc/shadow /etc/ssh/sshd_config; do
  if [ -e "$f" ]; then
    PERM=$(stat -c "%a" "$f")
    echo "  $f -> $PERM"
  fi
done

WORLD_WRITABLE=$(find /etc -xdev -type f -perm -0002 2>/dev/null | wc -l)
if [ "$WORLD_WRITABLE" -gt 0 ]; then
  warn "$WORLD_WRITABLE arquivos em etc com permissao de escrita para outros usuarios."
else
  ok "nenhum arquivo world writable encontrado em etc."
fi

SUID_COUNT=$(find / -xdev -perm -4000 -type f 2>/dev/null | wc -l)
echo "  binarios com bit SUID no sistema: $SUID_COUNT"

section "Modulo de seguranca do kernel"
if command -v aa-status >/dev/null 2>&1 && aa-status --enabled 2>/dev/null; then
  ok "AppArmor ativo."
elif command -v getenforce >/dev/null 2>&1; then
  echo "  SELinux: $(getenforce)"
else
  warn "nenhum modulo de confinamento AppArmor ou SELinux detectado ativo."
fi

section "Sincronizacao de horario NTP"
if systemctl is-active --quiet systemd-timesyncd 2>/dev/null || systemctl is-active --quiet chrony 2>/dev/null || systemctl is-active --quiet ntp 2>/dev/null; then
  ok "servico de sincronizacao de horario ativo importante para logs e certificados."
else
  warn "nenhum servico de NTP ativo detectado."
fi

echo ""
echo "=================================================="
echo " Resumo"
echo "=================================================="
echo -e "  ${C_OK}OK: $PASS${C_RESET}   ${C_WARN}Atencao: $WARN${C_RESET}   ${C_FAIL}Critico: $FAIL${C_RESET}"

if [ "$FAIL" -gt 0 ]; then
  echo -e "\n${C_FAIL}existem itens criticos priorize a correcao antes de seguir.${C_RESET}"
elif [ "$WARN" -gt 0 ]; then
  echo -e "\n${C_WARN}nenhum item critico mas ha pontos de atencao para revisar.${C_RESET}"
else
  echo -e "\n${C_OK}nenhum problema encontrado nesta checagem basica.${C_RESET}"
fi

if [ -n "$REPORT_FILE" ]; then
  echo ""
  echo "relatorio salvo em: $REPORT_FILE"
fi
echo "este script nao alterou nada no sistema."
