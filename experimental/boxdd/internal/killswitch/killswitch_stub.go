//go:build !linux && !(windows && (amd64 || arm64))

package killswitch

import "os"

func Enable(options Options) error { return os.ErrInvalid }

func Disable() error { return nil }
