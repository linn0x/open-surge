//go:build !darwin || !cgo

package main

func scriptNetwork(configured []string) object {
	return object{"v4": object{}, "v6": object{}, "wifi": object{}, "dns": append([]string{}, configured...)}
}
