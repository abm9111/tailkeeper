// Command helperecho stands in for the helper in the darwin launcher tests. It
// writes one report line to descriptor 3 (what it was given: its arguments, its
// environment, its directory, its standard input and output, its open
// descriptors and its process group) and then echoes everything it reads from
// descriptor 3 back until the other end closes, so a test can tell that nothing
// was written to it before the test wrote. It writes a line to standard error, and
// 4 KiB of it when started as "setup". It lives under testdata, so go vet ./...
// and the build ignore it; the tests build it by path.
package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// isNull reports whether f is /dev/null.
func isNull(f *os.File) bool {
	null, err := os.Stat(os.DevNull)
	if err != nil {
		return false
	}
	info, err := f.Stat()
	return err == nil && os.SameFile(null, info)
}

// openDescriptors lists the descriptors below 32 that are open.
func openDescriptors() string {
	var open []string
	for fd := 0; fd < 32; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil {
			open = append(open, strconv.Itoa(fd))
		}
	}
	return strings.Join(open, ",")
}

// isSocket reports whether descriptor fd is a socket.
func isSocket(fd int) bool {
	var st syscall.Stat_t
	return syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFSOCK
}

func main() {
	fds := openDescriptors()
	cwd, _ := os.Getwd()
	report := strings.Join([]string{
		"argv=" + strings.Join(os.Args[1:], ","),
		"env=" + strconv.Itoa(len(os.Environ())),
		"cwd=" + cwd,
		"stdin=" + strconv.FormatBool(isNull(os.Stdin)),
		"stdout=" + strconv.FormatBool(isNull(os.Stdout)),
		"fds=" + fds,
		"socket=" + strconv.FormatBool(isSocket(3)),
		"leader=" + strconv.FormatBool(syscall.Getpgrp() == os.Getpid()),
	}, ";") + "\n"
	_, _ = os.Stderr.WriteString("helperecho: started with " + strings.Join(os.Args[1:], ",") + "\n")
	if len(os.Args) == 2 && os.Args[1] == "setup" {
		_, _ = os.Stderr.WriteString(strings.Repeat("x", 4096))
	}
	channel := os.NewFile(3, "channel")
	if _, err := channel.WriteString(report); err != nil {
		os.Exit(2)
	}
	buf := make([]byte, 4096)
	for {
		n, err := channel.Read(buf)
		if n > 0 {
			if _, werr := channel.Write(buf[:n]); werr != nil {
				os.Exit(2)
			}
		}
		if err != nil {
			return
		}
	}
}
