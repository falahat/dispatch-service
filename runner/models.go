package runner

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/falahat/dispatch-service/internal/artifact"
)

// symlinkFile and sameFilesystemFunc are overridden in unit tests to exercise
// cross-filesystem EXDEV symlink mounting deterministically on a single disk.
var (
	symlinkFile        = os.Symlink
	sameFilesystemFunc = sameFilesystem
)

// modelUnavailable indicates this runner lacks the requested model (no
// models_root or missing model file/dir). The job is released as wrong_hardware
// so another runner in the lane that has the model can claim it.
type modelUnavailable struct{ reason string }

func (e *modelUnavailable) Error() string { return e.reason }

// modelBadInput indicates a malformed or disallowed model declaration (e.g.
// traversal, invalid path, escaping symlink, or non-regular special file).
type modelBadInput struct{ reason string }

func (e *modelBadInput) Error() string { return e.reason }

// mountModels exposes ONLY the relative paths declared in inv.Models from
// r.cfg.ModelsRoot under workdir/models/<rel>, returning a map from declared
// model path to workdir-relative mount path ("models/<rel>").
//
// Containment is enforced through os.Root + EvalSymlinks containment checks so
// traversal segments or escaping symlinks cannot escape ModelsRoot, and
// undeclared models remain invisible under workdir/models/.
//
// Zero-copy mounting:
//   - On the same filesystem, files are hardlinked (0 extra bytes).
//   - Across filesystems (e.g. RO GCS FUSE /weights -> NVMe /scratch/work,
//     EXDEV), files and directories are mounted via symlinks to the validated
//     read-only target inside ModelsRoot (0 bytes of workdir disk, <1 ms).
//   - Copying through os.Root is only used as a last-resort fallback if both
//     hardlink and symlink fail (e.g. Windows cross-drive without symlink priv).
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

	rootAbs, err := filepath.Abs(r.cfg.ModelsRoot)
	if err != nil {
		return nil, fmt.Errorf("models_root: %w", err)
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return nil, fmt.Errorf("models_root: %w", err)
	}

	destBase := filepath.Join(workdir, "models")
	if err := os.MkdirAll(destBase, 0o755); err != nil {
		return nil, fmt.Errorf("models workdir: %w", err)
	}
	sameFS := sameFilesystemFunc(rootReal, destBase)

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
				// If Lstat sees a symlink at rel, the link is broken or escaped root.
				if linfo, lerr := root.Lstat(rel); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
					return nil, &modelBadInput{reason: fmt.Sprintf("model %q: symlink target invalid or escapes models_root", rel)}
				}
				return nil, &modelUnavailable{reason: fmt.Sprintf("model %q: %v", rel, err)}
			}
			// os.Root rejects symlinks escaping ModelsRoot with a non-NotExist error.
			if _, lerr := root.Lstat(rel); lerr == nil {
				return nil, &modelBadInput{reason: fmt.Sprintf("model %q: %v", rel, err)}
			}
			return nil, fmt.Errorf("model %q: %w", rel, err)
		}

		srcReal, err := resolveInsideRoot(rootAbs, rootReal, rel)
		if err != nil {
			return nil, &modelBadInput{reason: fmt.Sprintf("model %q: %v", rel, err)}
		}

		dest := filepath.Join(destBase, filepath.FromSlash(rel))
		if !within(destBase, dest) {
			return nil, &modelBadInput{reason: fmt.Sprintf("model %q escapes models workdir", rel)}
		}

		// If an ancestor directory was already mounted as a symlink (e.g. a
		// caller declared both "dir" and "dir/file" on a cross-FS mount), do
		// not remove or write through the symlink into ModelsRoot.
		if ancestorIsSymlink(destBase, rel) {
			mounted[rel] = filepath.ToSlash(filepath.Join("models", rel))
			continue
		}

		switch {
		case info.Mode().IsRegular():
			if err := mountModelFile(root, rel, srcReal, dest); err != nil {
				return nil, fmt.Errorf("model %q: %w", rel, err)
			}
		case info.IsDir():
			if err := mountModelDir(root, rootAbs, rootReal, rel, srcReal, destBase, dest, sameFS); err != nil {
				return nil, fmt.Errorf("model %q: %w", rel, err)
			}
		default:
			return nil, &modelBadInput{reason: fmt.Sprintf("model %q is not a regular file or directory", rel)}
		}
		mounted[rel] = filepath.ToSlash(filepath.Join("models", rel))
	}
	return mounted, nil
}

// resolveInsideRoot resolves rootAbs/rel through symlinks and verifies the
// canonical target remains strictly inside rootReal.
func resolveInsideRoot(rootAbs, rootReal, rel string) (string, error) {
	resolved, err := filepath.EvalSymlinks(filepath.Join(rootAbs, filepath.FromSlash(rel)))
	if err != nil {
		return "", err
	}
	if !within(rootReal, resolved) {
		return "", fmt.Errorf("resolved path escapes models_root")
	}
	return resolved, nil
}

// ancestorIsSymlink reports whether any strict parent directory of rel under
// destBase is already a symlink.
func ancestorIsSymlink(destBase, rel string) bool {
	parts := strings.Split(rel, "/")
	cur := destBase
	for _, seg := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// mountModelFile mounts a validated regular file at dst with zero disk copy:
// hardlink first (same FS), symlink fallback on EXDEV/link error, and
// copyFromRoot only if both fail.
func mountModelFile(root *os.Root, rel, srcReal, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if dinfo, err := os.Lstat(dst); err == nil {
		if sinfo, serr := os.Stat(srcReal); serr == nil && os.SameFile(dinfo, sinfo) {
			return nil
		}
		if err := os.Remove(dst); err != nil {
			return err
		}
	}
	if err := linkFile(srcReal, dst); err == nil {
		return nil
	}
	if err := symlinkFile(srcReal, dst); err == nil {
		return nil
	}
	return copyFromRoot(root, rel, dst)
}

// mountModelDir mounts a validated directory under destBase. Across
// filesystems, symlinks the directory directly in O(1) without walking or
// copying multi-GB weights; on the same filesystem, walks root.FS() and
// hardlinks each regular file (falling back to symlink per file on EXDEV).
func mountModelDir(root *os.Root, rootAbs, rootReal, rel, srcReal, destBase, dest string, sameFS bool) error {
	if !sameFS {
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if dinfo, err := os.Lstat(dest); err == nil {
			if dinfo.Mode()&os.ModeSymlink != 0 {
				if target, rerr := os.Readlink(dest); rerr == nil && target == srcReal {
					return nil
				}
				if err := os.Remove(dest); err != nil {
					return err
				}
			} else if err := removeAllSafe(dest); err != nil {
				return err
			}
		}
		if err := symlinkFile(srcReal, dest); err == nil {
			return nil
		}
	}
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
			if _, lerr := root.Lstat(p); lerr == nil {
				return &modelBadInput{reason: fmt.Sprintf("path %q: %v", p, err)}
			}
			return err
		}
		if !info.Mode().IsRegular() {
			return &modelBadInput{reason: fmt.Sprintf("path %q is not a regular file", p)}
		}
		pReal, err := resolveInsideRoot(rootAbs, rootReal, p)
		if err != nil {
			return &modelBadInput{reason: fmt.Sprintf("path %q: %v", p, err)}
		}
		return mountModelFile(root, p, pReal, dst)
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
	if _, err := os.Lstat(dst); err == nil {
		removeReadOnly(dst)
	}
	return os.Rename(tmpName, dst)
}
