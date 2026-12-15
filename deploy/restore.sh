#!/usr/bin/env bash
# 恢复独立的 powguard 快照。每次尝试使用独立目录，绝不复用旧回滚副本。
set -euo pipefail
umask 077

BACKUP_FILE="${1:-}"
DB_PATH="${POWGUARD_DB_PATH:-/var/lib/powguard/powguard.sqlite3}"
MASTER_KEY="${MASTER_KEY:-${POWGUARD_MASTER_KEY:-}}"
POWGUARD_BIN="${POWGUARD_BIN:-/usr/local/bin/powguard}"
SERVICE="${SERVICE:-powguard}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:3000/healthz}"

if [[ ! -f "$BACKUP_FILE" || ! -s "$BACKUP_FILE" || "$BACKUP_FILE" -ef "$DB_PATH" ]]; then
  echo "用法：MASTER_KEY=<key> $0 <独立的非空备份文件>" >&2
  exit 1
fi
if [[ -s "${BACKUP_FILE}-wal" ]]; then
  echo "请使用 backup 创建的独立快照，输入文件还有 WAL" >&2
  exit 1
fi

stop_service() {
  systemctl stop "$SERVICE" || return 1
  local state
  state=$(systemctl show -p ActiveState --value "$SERVICE") || return 1
  [[ "$state" == inactive ]]
}

# 只有确认服务停止后才能移动数据库。失败时始终保留原先的完整副本。
rollback() {
  local suffix
  if [[ "$phase" == starting ]]; then
    stop_service || { echo "无法确认服务停止，保留现场，请人工检查" >&2; return 1; }
  fi
  # 若只移动了部分旧文件，尚未移动的文件留在原位。
  if [[ "$phase" != saving ]]; then
    for suffix in '' -wal -shm; do
      if [[ -e "$DB_PATH$suffix" ]]; then
        mv "$DB_PATH$suffix" "$work/failed$suffix" || return 1
      fi
    done
  fi
  # 先准备全部副本，主库最后就位。复制失败也保留 previous 三件套。
  for suffix in '' -wal -shm; do
    if [[ -f "$work/previous$suffix" ]]; then
      cp -p "$work/previous$suffix" "$work/rollback$suffix" || return 1
    fi
  done
  for suffix in -wal -shm ''; do
    if [[ -f "$work/rollback$suffix" ]]; then
      mv "$work/rollback$suffix" "$DB_PATH$suffix" || return 1
    fi
  done
  echo "已还原先前的数据库文件，服务保持停止，请确认配置后启动" >&2
}

finish() {
  local code=$?
  trap - EXIT INT TERM
  case "$phase" in
    staging)
      if [[ -n "$work" ]]; then
        rm -f "$work/candidate" "$work/candidate-wal" "$work/candidate-shm"
        rmdir "$work" || true
      fi ;;
    saving|publishing|starting)
      echo "恢复失败，回滚目录 $work" >&2
      if ! rollback; then
        echo "自动回滚中止，请保留 $work 和恢复锁 $lock 并人工检查" >&2
        exit 1
      fi
      code=1 ;;
  esac
  rmdir "$lock"
  exit "$code"
}

lock="${DB_PATH}.restore.lock"
mkdir "$lock" || { echo "无法获取恢复锁 $lock" >&2; exit 1; }
phase=staging
work=''
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
work=$(mktemp -d "${DB_PATH}.pre-restore.XXXXXXXX")
install -m 0600 -o powguard -g powguard "$BACKUP_FILE" "$work/candidate"
if [[ -f "${BACKUP_FILE}.sha256" ]]; then
  # 兼容旧清单中的绝对路径，只核对本次实际安装的字节。
  read -r expected _ < "${BACKUP_FILE}.sha256"
  actual=$(sha256sum < "$work/candidate")
  [[ "${actual%% *}" == "$expected" ]] || { echo "快照 SHA256 校验失败" >&2; exit 1; }
fi
# 老版本对未知命令会启动服务，先检查命令支持情况。
if ! "$POWGUARD_BIN" --help 2>&1 | grep -q 'check-db'; then
  echo "请将 POWGUARD_BIN 指向支持 check-db 的运维二进制" >&2
  exit 1
fi
"$POWGUARD_BIN" check-db --db "$work/candidate"
if [[ -n "$MASTER_KEY" ]]; then
  "$POWGUARD_BIN" verify-keys --db "$work/candidate" --master-key "$MASTER_KEY"
else
  echo "未提供 MASTER_KEY，跳过密文预检" >&2
fi

stop_service || { echo "停服失败或状态不确定，未切换数据库" >&2; exit 1; }
echo "回滚目录 $work"
phase=saving
for suffix in '' -wal -shm; do
  if [[ -e "$DB_PATH$suffix" ]]; then
    mv "$DB_PATH$suffix" "$work/previous$suffix"
  fi
done
phase=publishing
mv "$work/candidate" "$DB_PATH"
phase=starting
systemctl start "$SERVICE"
for attempt in 1 2 3 4 5; do
  if systemctl is-active --quiet "$SERVICE" && curl -fsS --max-time 3 "$HEALTH_URL" >/dev/null; then
    phase=complete
    echo "恢复完成，健康检查通过，回滚目录 $work"
    exit 0
  fi
  if [[ "$attempt" != 5 ]]; then sleep 1; fi
done
echo "恢复后服务健康检查失败" >&2
exit 1
