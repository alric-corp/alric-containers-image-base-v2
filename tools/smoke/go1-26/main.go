package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// build is set when the binary is built: "<unit>/<architecture>", for example "go1-26/arm64".
// The Dockerfile passes it with GOFLAGS=-ldflags=-X=main.build=${SMOKE_UNIT}/${TARGETARCH}, so the
// unit comes from the build argument and the architecture from the platform of the build. Empty or
// malformed, the smoke fails: nothing is assumed.
var build string

// expectation gives the Go family and the architecture the build asks for. The family of a unit
// go1-NN is go1.NN, so the same smoke serves every Go unit of the catalog without naming one.
func expectation(value string) (family string, arch string, ok bool) {
	unit, arch, found := strings.Cut(value, "/")
	digits, isGo := strings.CutPrefix(unit, "go1-")
	if !found || !isGo || digits == "" || strings.Trim(digits, "0123456789") != "" ||
		(arch != "amd64" && arch != "arm64") {
		return "", "", false
	}
	return "go1." + digits, arch, true
}

func main() {
	numbers := []int{1, 2, 3, 4, 5}
	result := 0
	for _, number := range numbers {
		result += number * number
	}
	family, arch, ok := expectation(build)
	if !ok {
		fmt.Fprintln(os.Stderr, "consumer build unit or architecture is missing or malformed")
		os.Exit(1)
	}
	version := runtime.Version()
	if result != 55 || os.Getuid() != 10000 || os.Getgid() != 10000 ||
		runtime.GOOS != "linux" || runtime.GOARCH != arch ||
		!(version == family || strings.HasPrefix(version, family+".")) {
		fmt.Fprintln(os.Stderr, "consumer result, identity, platform or Go family differs")
		os.Exit(1)
	}
	output := map[string]any{
		"status": "ok", "go_version": version, "go_family": family,
		"platform_system": runtime.GOOS, "platform_machine": runtime.GOARCH,
		"uid": os.Getuid(), "gid": os.Getgid(),
		"operation": map[string]any{"name": "sum_of_squares", "input": numbers, "result": result},
	}
	if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
		fmt.Fprintln(os.Stderr, "consumer JSON could not be written")
		os.Exit(1)
	}
}
