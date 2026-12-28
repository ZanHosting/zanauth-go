package zanauth

// Version is the SDK version sent in the User-Agent header.
const Version = "0.202612.0"

// userAgent is the minimal User-Agent header required by the SDK design:
// only the SDK name and version, nothing about the caller's environment.
const userAgent = "zanauth-go/" + Version
