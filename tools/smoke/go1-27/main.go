package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

func main() {
	numbers := []int{1, 2, 3, 4, 5}
	result := 0
	for _, number := range numbers {
		result += number * number
	}
	version := runtime.Version()
	if result != 55 || os.Getuid() != 10000 || os.Getgid() != 10000 ||
		runtime.GOOS != "linux" || (runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64") ||
		!(version == "go1.27" || strings.HasPrefix(version, "go1.27.")) {
		fmt.Fprintln(os.Stderr, "consumer result, identity, platform or Go major differs")
		os.Exit(1)
	}
	output := map[string]any{
		"status": "ok", "go_version": version,
		"platform_system": runtime.GOOS, "platform_machine": runtime.GOARCH,
		"uid": os.Getuid(), "gid": os.Getgid(),
		"operation": map[string]any{"name": "sum_of_squares", "input": numbers, "result": result},
	}
	if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
		fmt.Fprintln(os.Stderr, "consumer JSON could not be written")
		os.Exit(1)
	}
}
