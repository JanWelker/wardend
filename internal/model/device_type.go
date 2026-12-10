package model

// Device types as sent by clients in device_type.
const (
	DeviceAndroid           = 0
	DeviceIOS               = 1
	DeviceChromeExtension   = 2
	DeviceFirefoxExtension  = 3
	DeviceOperaExtension    = 4
	DeviceEdgeExtension     = 5
	DeviceWindowsDesktop    = 6
	DeviceMacOSDesktop      = 7
	DeviceLinuxDesktop      = 8
	DeviceChromeBrowser     = 9
	DeviceFirefoxBrowser    = 10
	DeviceOperaBrowser      = 11
	DeviceEdgeBrowser       = 12
	DeviceIEBrowser         = 13
	DeviceUnknownBrowser    = 14
	DeviceAndroidAmazon     = 15
	DeviceUWP               = 16
	DeviceSafariBrowser     = 17
	DeviceVivaldiBrowser    = 18
	DeviceVivaldiExtension  = 19
	DeviceSafariExtension   = 20
	DeviceSDK               = 21
	DeviceServer            = 22
	DeviceWindowsCLI        = 23
	DeviceMacOSCLI          = 24
	DeviceLinuxCLI          = 25
	DeviceDuckDuckGoBrowser = 26
)

var deviceTypeNames = map[int]string{
	DeviceAndroid: "Android", DeviceIOS: "iOS", DeviceChromeExtension: "Chrome Extension",
	DeviceFirefoxExtension: "Firefox Extension", DeviceOperaExtension: "Opera Extension",
	DeviceEdgeExtension: "Edge Extension", DeviceWindowsDesktop: "Windows", DeviceMacOSDesktop: "macOS",
	DeviceLinuxDesktop: "Linux", DeviceChromeBrowser: "Chrome", DeviceFirefoxBrowser: "Firefox",
	DeviceOperaBrowser: "Opera", DeviceEdgeBrowser: "Edge", DeviceIEBrowser: "Internet Explorer",
	DeviceUnknownBrowser: "Unknown Browser", DeviceAndroidAmazon: "Android", DeviceUWP: "UWP",
	DeviceSafariBrowser: "Safari", DeviceVivaldiBrowser: "Vivaldi", DeviceVivaldiExtension: "Vivaldi Extension",
	DeviceSafariExtension: "Safari Extension", DeviceSDK: "SDK", DeviceServer: "Server",
	DeviceWindowsCLI: "Windows CLI", DeviceMacOSCLI: "macOS CLI", DeviceLinuxCLI: "Linux CLI",
	DeviceDuckDuckGoBrowser: "DuckDuckGo",
}

// DeviceTypeName returns the display name of a device type ("Unknown Browser"
// for unknown values).
func DeviceTypeName(t int) string {
	if n, ok := deviceTypeNames[t]; ok {
		return n
	}
	return deviceTypeNames[DeviceUnknownBrowser]
}

// IsMobileDevice reports whether t is a mobile app.
func IsMobileDevice(t int) bool {
	return t == DeviceAndroid || t == DeviceIOS || t == DeviceAndroidAmazon
}

// IsDesktopDevice reports whether t is a desktop app.
func IsDesktopDevice(t int) bool {
	return t == DeviceWindowsDesktop || t == DeviceMacOSDesktop || t == DeviceLinuxDesktop || t == DeviceUWP
}
