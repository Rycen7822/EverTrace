package security

import (
	"errors"

	"golang.org/x/sys/unix"
)

func OpenNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags, mode)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func OpenatNoEINTR(dirFD int, path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirFD, path, flags, mode)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func FstatNoEINTR(fd int, st *unix.Stat_t) error {
	for {
		err := unix.Fstat(fd, st)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func FstatatNoEINTR(dirFD int, path string, st *unix.Stat_t, flags int) error {
	for {
		err := unix.Fstatat(dirFD, path, st, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func LstatNoEINTR(path string, st *unix.Stat_t) error {
	return FstatatNoEINTR(unix.AT_FDCWD, path, st, unix.AT_SYMLINK_NOFOLLOW)
}

func ReadNoEINTR(fd int, buf []byte) (int, error) {
	for {
		n, err := unix.Read(fd, buf)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}

func PreadNoEINTR(fd int, buf []byte, offset int64) (int, error) {
	for {
		n, err := unix.Pread(fd, buf, offset)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}

func WriteAllFD(fd int, buf []byte) error {
	for len(buf) > 0 {
		n, err := unix.Write(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

func FsyncFD(fd int) error {
	for {
		err := unix.Fsync(fd)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func FsyncDir(path string) error {
	fd, err := OpenNoEINTR(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	syncErr := FsyncFD(fd)
	closeErr := unix.Close(fd)
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func FchmodNoEINTR(fd int, mode uint32) error {
	for {
		err := unix.Fchmod(fd, mode)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func RenameatNoEINTR(oldDirFD int, oldPath string, newDirFD int, newPath string) error {
	for {
		err := unix.Renameat(oldDirFD, oldPath, newDirFD, newPath)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func Renameat2NoEINTR(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
	for {
		err := unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
