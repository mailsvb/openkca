//go:build !unix

package config

import "os"

// keepOwner does nothing: the folder's ACLs decide who may read the file.
func keepOwner(*os.File, os.FileInfo) error { return nil }
