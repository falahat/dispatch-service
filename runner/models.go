package runner

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/falahat/dispatch-service/internal/artifact"
)

// mountModels materializes ONLY the relative paths declared in inv.Models from
// r.cfg.ModelsRoot into workdir/models/<rel>, returning a map from declared
// model path to workdir-relative mount path ("models/<rel>"). Containment is
// enforced through os.Root so symlinks or traversal segments cannot escape
// ModelsRoot, and undeclared models remain invisible to the compute container.
func (r *Runner) mountModels(workdir string, declared []string) (map[string]string, error) {
	if len(declared) == 0 {
		return nil, nil
	}
	if r.cfg.ModelsRoot == "" {
		return nil, errors.New("models requested but runner has no models_root configured")
	}
	root, err := os.OpenRoot(r.cfg.ModelsRoot)
	if err != nil {
		return nil, fmt.Errorf("models_root: %w", err)
	}
	defer root.Close()

	destBase := filepath.Join(workdir, "models")
	mounted := make(map[string]string, len(declared))
	for _, rel := range declared {
		if err := artifact.ValidatePlacePath(rel); err != nil {
			return nil, fmt.Errorf("model %q: %w", rel, err)
		}
		info, err := root.Stat(rel)
		if err != nil {
			return nil, fmt.Errorf("model %q: %w", rel, err)
		}
		dest := filepath.Join(destBase, filepath.FromSlash(rel))
		if !within(destBase, dest) {
			return nil, fmt.Errorf("model %q escapes models workdir", rel)
		}
		switch {
		case info.Mode().IsRegular():
			if err := r.materializeModelFile(root, rel, dest); err != nil {
				return nil, fmt.Errorf("model %q: %w", rel, err)
			}
		case info.IsDir():
			if err := r.materializeModelDir(root, rel, destBase); err != nil {
				return nil, fmt.Errorf("model %q: %w", rel, err)
			}
		default:
			return nil, fmt.Errorf("model %q is not a regular file or directory", rel)
		}
		mounted[rel] = filepath.ToSlash(filepath.Join("models", rel))
	}
	return mounted, nil
}

func (r *Runner) materializeModelFile(root *os.Root, rel, dst string) error {
	linfo, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if linfo.Mode().IsRegular() {
		src := filepath.Join(r.cfg.ModelsRoot, filepath.FromSlash(rel))
		return linkOrCopyFile(src, dst)
	}
	// Symlink staying inside root (already checked via root.Stat): copy through
	// the confined handle rather than hard-linking a symlink.
	return copyFromRoot(root, rel, dst)
}

func (r *Runner) materializeModelDir(root *os.Root, rel, destBase string) error {
	return fs.WalkDir(root.FS(), rel, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(destBase, filepath.FromSlash(p))
		if !within(destBase, dst) {
			return fmt.Errorf("path %q escapes models workdir", p)
		}
		if entry.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		info, err := root.Stat(p)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("path %q is not a regular file", p)
		}
		return r.materializeModelFile(root, p, dst)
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
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}
