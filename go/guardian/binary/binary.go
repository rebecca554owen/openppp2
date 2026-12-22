package binary

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var versionRe = regexp.MustCompile(`(?i)version:\s*(\S+)`)
var versionStrRe = regexp.MustCompile(`\b(v?\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9a-fA-F]{6,})?)\b`)

func computeSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// detectVersion reads the version from the binary. The "strings" scan is
// passive; running the file is only done when allowExec is true, i.e. the file
// is a plausible ppp binary located in a trusted directory.
func detectVersion(path string, allowExec bool) string {
	// Prefer the program's own --version banner: scanning an ELF with strings
	// can match unrelated embedded library versions (for example 8.0.0).
	// A wrapper/CLI may return a non-zero exit code after printing the banner,
	// so ignore the exit status and only parse stdout/stderr.
	if allowExec {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, path, "--version")
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		_ = cmd.Run()
		cancel()
		if m := versionRe.FindStringSubmatch(buf.String()); m != nil {
			return m[1]
		}
	}

	// Passive fallback for non-executable/registered-only files.
	if _, err := exec.LookPath("strings"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "strings", path)
		var buf bytes.Buffer
		cmd.Stdout = &buf
		if err := cmd.Run(); err == nil {
			if m := versionStrRe.FindStringSubmatch(buf.String()); m != nil {
				return m[1]
			}
		}
	}

	return "unknown"
}

// resolveBinaryTarget lets a small launcher script (for example a wrapper that
// invokes a bundled loader/ppp pair) declare the real payload binary via a
// `# guardian-target=/absolute/path` comment. Size/hash/arch then describe the
// payload instead of the wrapper script itself.
func resolveBinaryTarget(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return path
	}
	buf := make([]byte, 4096)
	n, _ := f.Read(buf)
	_ = f.Close()
	data := buf[:n]
	if !bytes.HasPrefix(data, []byte("#!")) {
		return path
	}
	const prefix = "# guardian-target="
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		target := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		if target == "" || !filepath.IsAbs(target) {
			return path
		}
		stat, err := os.Stat(target)
		if err != nil || !stat.Mode().IsRegular() || stat.Mode()&0o111 == 0 {
			return path
		}
		return filepath.Clean(target)
	}
	return path
}

func detectArch(path string) string {
	if out, err := exec.Command("file", path).Output(); err == nil {
		text := strings.ToLower(string(out))
		switch {
		case strings.Contains(text, "x86-64") || strings.Contains(text, "x86_64"):
			return "amd64"
		case strings.Contains(text, "aarch64") || strings.Contains(text, "arm64"):
			return "arm64"
		case strings.Contains(text, "arm"):
			return "arm"
		case strings.Contains(text, "386") || strings.Contains(text, "i386"):
			return "386"
		}
	}
	name := strings.ToLower(filepath.Base(path))
	for _, arch := range []string{"amd64", "arm64", "arm", "386"} {
		if strings.Contains(name, arch) {
			return arch
		}
	}
	return runtime.GOARCH
}

func copyFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}
