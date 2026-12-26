package buildinfo

// Version is the semantic version of EverTrace. Override via -ldflags -X.
var Version = "0.0.0"

// BuildID identifies the VCS revision or release build. Override via -ldflags -X.
var BuildID = "dev"

// UserAgent returns the HTTP User-Agent header value for outbound EverTrace requests.
func UserAgent() string {
	return "evertrace/" + Version
}
