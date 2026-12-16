// Exercise the output ACL test with faccessat2 unavailable. This adds one
// restriction to the container defaults before executing the test binary.
package main

import (
	"log"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	runtime.LockOSThread()
	if os.Geteuid() == 0 {
		log.Fatal("ACL tests require a non-root user")
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		log.Fatal(err)
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_FACCESSAT2, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, err := unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0, 0); err != 0 {
		log.Fatal(err)
	}
	runtime.KeepAlive(&program)
	const test = "/opt/output.test"
	log.Fatal(unix.Exec(test, []string{test, "-test.run=^TestCheckDestinationACLGrantENOSYS$", "-test.v=test2json", "-test.count=1", "-test.timeout=30s"}, os.Environ()))
}
