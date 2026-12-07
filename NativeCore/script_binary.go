package main

import (
	"github.com/dop251/goja"
)

// JavaScript receives a typed array. At the Go boundary HTTP bodies remain byte strings.
func scriptGlobal(vm *goja.Runtime, key string, value any, binary bool) any {
	if !binary || (key != "$request" && key != "$response") {
		return value
	}
	obj, ok := value.(object)
	if !ok {
		return value
	}
	body, ok := obj["body"].(string)
	if !ok {
		return value
	}
	bytes, err := vm.New(vm.Get("Uint8Array"), vm.ToValue(vm.NewArrayBuffer([]byte(body))))
	if err != nil {
		panic(err)
	}
	result := vm.NewObject()
	for k, v := range obj {
		if k == "body" {
			result.Set(k, bytes)
		} else {
			result.Set(k, v)
		}
	}
	return result
}

func stringifyResult(vm *goja.Runtime, stringify goja.Callable, value goja.Value, binary bool) (goja.Value, map[string]string, error) {
	bodies := map[string]string{}
	if !binary {
		v, e := stringify(goja.Undefined(), value)
		return v, bodies, e
	}
	root, ok := value.(*goja.Object)
	if !ok {
		v, e := stringify(goja.Undefined(), value)
		return v, bodies, e
	}
	nested := root.Get("response")
	replacer := func(call goja.FunctionCall) goja.Value {
		key := call.Argument(0).String()
		v := call.Argument(1)
		if key != "body" || (call.This != root && call.This != nested) {
			return v
		}
		if bytes, ok := v.Export().([]uint8); ok {
			if len(bytes) > 32<<20 {
				panic(vm.NewTypeError("binary body exceeds 32 MiB"))
			}
			dest := "body"
			if call.This != root {
				dest = "response"
			}
			bodies[dest] = string(bytes)
			return goja.Null()
		}
		return v
	}
	v, e := stringify(goja.Undefined(), value, vm.ToValue(replacer))
	return v, bodies, e
}
