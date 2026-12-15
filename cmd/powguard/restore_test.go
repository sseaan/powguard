package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 所有文件均在临时目录，服务命令、属主设置和网络探测全部替换为本地脚本。
func TestRestoreScript(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("requires bash")
	}
	for _, scenario := range []string{"copy", "checksum", "invalid", "key", "stop", "active", "move", "publish", "start", "health", "retry", "success"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			check := func(path, want string) {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil || string(data) != want {
					t.Fatalf("%s: got %q want %q, %v", path, data, want, err)
				}
			}
			write("systemctl", `#!/bin/bash
printf '%s\n' "$1" >> "$LOG"
case $1 in
stop) [[ $SCENARIO != stop ]] ;;
show) if [[ $SCENARIO == active ]]; then echo active; else echo inactive; fi ;;
start) echo new > "$POWGUARD_DB_PATH-wal"; [[ $SCENARIO != start ]] ;;
is-active) exit 0 ;;
*) exit 1 ;;
esac
`)
			write("install", "#!/bin/bash\n[[ $SCENARIO != copy ]] && cp \"$7\" \"$8\"\n")
			write("mv", `#!/bin/bash
if [[ $SCENARIO == move && $1 == "$POWGUARD_DB_PATH-wal" ]]; then exit 1; fi
if [[ $SCENARIO == publish && $1 == */candidate ]]; then exit 1; fi
exec /bin/mv "$@"
`)
			write("curl", "#!/bin/bash\n[[ $SCENARIO != health && $SCENARIO != retry ]]\n")
			write("sleep", "#!/bin/bash\nexit 0\n")
			write("powguard", `#!/bin/bash
case $1 in
--help) echo check-db ;;
check-db) [[ $SCENARIO != invalid ]] ;;
verify-keys) [[ $SCENARIO != key ]] ;;
*) exit 1 ;;
esac
`)
			write("sha256sum", "#!/bin/bash\ncat >/dev/null; echo 'computed  -'\n")
			write("snapshot", "B")
			write("snapshot.sha256", "computed  /old/path\n")
			if scenario == "checksum" {
				write("snapshot.sha256", "other  /old/path\n")
			}
			db := filepath.Join(dir, "live")
			for _, suffix := range []string{"", "-wal", "-shm"} {
				write("live"+suffix, "A"+suffix)
			}
			attempts := 1
			if scenario == "retry" {
				attempts = 2
			}
			for i := 0; i < attempts; i++ {
				cmd := exec.Command("bash", "../../deploy/restore.sh", filepath.Join(dir, "snapshot"))
				cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "POWGUARD_DB_PATH=" + db, "POWGUARD_BIN=" + filepath.Join(dir, "powguard"), "LOG=" + filepath.Join(dir, "log"), "SCENARIO=" + scenario, "MASTER_KEY=test-only"}
				output, err := cmd.CombinedOutput()
				if (err == nil) != (scenario == "success") {
					t.Fatalf("attempt %d: %v\n%s", i, err, output)
				}
				if scenario == "success" {
					check(db, "B")
					check(db+"-wal", "new\n")
				} else {
					for _, suffix := range []string{"", "-wal", "-shm"} {
						check(db+suffix, "A"+suffix)
					}
				}
			}
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			switch scenario {
			case "copy", "checksum", "invalid", "key":
				if len(log) != 0 {
					t.Fatal("preflight failure stopped service")
				}
			case "stop", "active":
				if strings.Contains(string(log), "start") || !strings.HasPrefix(string(log), "stop") {
					t.Fatal(string(log))
				}
			case "start", "health", "retry", "success":
				backups, err := filepath.Glob(db + ".pre-restore.*")
				if err != nil || len(backups) != attempts {
					t.Fatalf("backups: %v, %v", backups, err)
				}
				for _, work := range backups {
					for _, suffix := range []string{"", "-wal", "-shm"} {
						check(filepath.Join(work, "previous"+suffix), "A"+suffix)
					}
				}
			}
		})
	}
}
