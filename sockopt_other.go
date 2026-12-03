//go:build !unix

package main

import "syscall"

func reuseAddrPort(string, string, syscall.RawConn) error { return nil }
