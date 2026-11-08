package main

import "syscall"

// capNetBindService ist CAP_NET_BIND_SERVICE aus linux/capability.h.
const capNetBindService = 10

// procAttr startet einen Dienst als eigener Benutzer; bindLow erlaubt Ports unter 1024
// wie AmbientCapabilities=CAP_NET_BIND_SERVICE in den systemd-Units.
func procAttr(user string, bindLow, withGroups bool) (*syscall.SysProcAttr, error) {
	uid, gid, groups, err := containerUserIDs(user, withGroups)
	if err != nil {
		return nil, err
	}
	attr := &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGTERM,
	}
	if bindLow {
		attr.AmbientCaps = []uintptr{capNetBindService}
	}
	return attr, nil
}
