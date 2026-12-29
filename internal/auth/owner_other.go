//go:build !unix

package auth

// ownAsFolder does nothing: on Windows a file gets its folder's ACLs.
func ownAsFolder(string) error { return nil }
