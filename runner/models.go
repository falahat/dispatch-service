package runner

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/falahat/dispatch-service/internal/artifact"
)

// modelUnavailable indicates this runner lacks the requested model (no
// models_root or missing model file/dir). The job is released as wrong_hardware
// so another runner in the lane that has the model can claim it.
type modelUnavailable struct{ reason string }

func (e *modelUnavailable) Error() string { return e.reason }

// modelBadInput indicates a malformed or disallowed model declaration (e.g.
// traversal, invalid path, or non-regular special file).
type modelBadInput struct{ reason string }

func (e *modelBadInput) Error() string { return e.reason }

// mountModels materializes ONLY the relative paths declared in inv.Models from
// r.cfg.ModelsRoot into workdir/models/<rel>, returning a map from declared
// model path to workdir-relative mount path ("models/<rel>"). Containment is
// enforced through os.Root so symlinks or traversal segments cannot escape
// ModelsRoot, and undeclared models remain invisible to the compute container.
// Files are always copied through os.Root (never hardlinked directly to host
// ModelsRoot) so a same-UID compute container can never poison host weights.
func (r *Runner) mountModels(workdir string, declared []string) (map[string]string, error) {
	if len(declared) == 0 {
		return nil, nil
	}
	if r.cfg.ModelsRoot == "" {
		return nil, &modelUnavailable{reason: "models requested but runner has no models_root configured"}
	}
	root, err := os.OpenRoot(r.cfg.ModelsRoot)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &modelUnavailable{reason: fmt.Sprintf("models_root: %v", err)}
		}
		return nil, fmt.Errorf("models_root: %w", err)
	}
	defer root.Close()

	destBase := filepath.Join(workdir, "models")
	mounted := make(map[string]string, len(declared))
	seen := make(map[string]bool, len(declared))
	for _, rel := range declared {
		if err := artifact.ValidatePlacePath(rel); err != nil {
			return nil, &modelBadInput{reason: fmt.Sprintf("model %q: %v", rel, err)}
		}
		if seen[rel] {
			continue
		}
		seen[rel] = true
		info, err := root.Stat(rel)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, &modelUnavailable{reason: fmt.Sprintf("model %q: %v", rel, err)}
			}
			return nil, fmt.Errorf("model %q: %w", rel, err)
		}
		dest := filepath.Join(destBase, filepath.FromSlash(rel))
		if !within(destBase, dest) {
			return nil, &modelBadInput{reason: fmt.Sprintf("model %q escapes models workdir", rel)}
		}
		switch {
		case info.Mode().IsRegular():
			if err := copyFromRoot(root, rel, dest); err != nil {
				return nil, fmt.Errorf("model %q: %w", rel, err)
			}
		case info.IsDir():
			if err := materializeModelDir(root, rel, destBase); err != nil {
				return nil, fmt.Errorf("model %q: %w", rel, err)
			}
		default:
			return nil, &modelBadInput{reason: fmt.Sprintf("model %q is not a regular file or directory", rel)}
		}
		mounted[rel] = filepath.ToSlash(filepath.Join("models", rel))
	}
	return mounted, nil
}

func materializeModelDir(root *os.Root, rel, destBase string) error {
	return fs.WalkDir(root.FS(), rel, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(destBase, filepath.FromSlash(p))
		if !within(destBase, dst) {
			return &modelBadInput{reason: fmt.Sprintf("path %q escapes models workdir", p)}
		}
		if entry.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		info, err := root.Stat(p)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return &modelBadInput{reason: fmt.Sprintf("path %q is not a regular file", p)}
		}
		return copyFromRoot(root, p, dst)
	})
}

func copyFromRoot(root *os.Root, rel, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".model-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer removeReadOnly(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	mode := os.FileMode(0o444)
	if runtime.GOOS == "windows" {
		mode = 0o644
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		removeReadOnly(dst)
	}
	return os.Rename(tmpName, dst)
}
