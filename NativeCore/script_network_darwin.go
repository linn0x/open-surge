//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdlib.h>

static char *scriptNetworkField(const char *key, const char *field) {
 CFStringRef path=CFStringCreateWithCString(NULL,key,kCFStringEncodingUTF8);
 CFStringRef name=CFStringCreateWithCString(NULL,field,kCFStringEncodingUTF8);
 CFDictionaryRef dict=(CFDictionaryRef)SCDynamicStoreCopyValue(NULL,path);
 CFRelease(path);
 char *result=NULL;
 if (dict && CFGetTypeID(dict)==CFDictionaryGetTypeID()) {
  CFTypeRef value=CFDictionaryGetValue(dict,name);
  CFStringRef joined=NULL;
  if (value && CFGetTypeID(value)==CFArrayGetTypeID()) {
   CFArrayRef array=(CFArrayRef)value;
   Boolean valid=true;
   for (CFIndex i=0;i<CFArrayGetCount(array);i++)
    if (CFGetTypeID(CFArrayGetValueAtIndex(array,i))!=CFStringGetTypeID()) valid=false;
   if(valid) joined=CFStringCreateByCombiningStrings(NULL,array,CFSTR("\n"));
  } else if (value && CFGetTypeID(value)==CFStringGetTypeID()) joined=(CFStringRef)CFRetain(value);
  if(joined){
   CFIndex size=CFStringGetMaximumSizeForEncoding(CFStringGetLength(joined),kCFStringEncodingUTF8)+1;
   result=(char *)malloc(size);
   if(result && !CFStringGetCString(joined,result,size,kCFStringEncodingUTF8)){free(result);result=NULL;}
   CFRelease(joined);
  }
 }
 if(dict)CFRelease(dict);
 CFRelease(name);
 return result;
}
*/
import "C"
import (
	"strings"
	"unsafe"
)

func macNetworkField(path, field string) string {
	p := C.CString(path)
	f := C.CString(field)
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(f))
	value := C.scriptNetworkField(p, f)
	if value == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(value))
	return C.GoString(value)
}

func scriptNetwork(configured []string) object {
	network := object{"wifi": object{}}
	for _, v := range []string{"4", "6"} {
		global := "State:/Network/Global/IPv" + v
		iface := macNetworkField(global, "PrimaryInterface")
		state := object{}
		if iface != "" {
			state["primaryInterface"] = iface
			if addresses := macNetworkField("State:/Network/Interface/"+iface+"/IPv"+v, "Addresses"); addresses != "" {
				state["primaryAddress"] = strings.Split(addresses, "\n")[0]
			}
			if router := macNetworkField(global, "Router"); router != "" {
				state["primaryRouter"] = router
			}
		}
		network["v"+v] = state
	}
	servers := []string{}
	if dns := macNetworkField("State:/Network/Global/DNS", "ServerAddresses"); dns != "" {
		servers = strings.Split(dns, "\n")
	} else {
		servers = append(servers, configured...)
	}
	network["dns"] = servers
	return network
}
