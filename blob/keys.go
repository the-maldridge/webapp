package blob

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

// Key grammar bounds. The totals are the numbers an application can write
// into a database column without a custom type (1024 bytes fits every
// indexed column GORM can create without complaints), and the per-segment
// limit keeps any one directory entry name legal on every filesystem the
// filesystem backend is expected to meet — ext4, xfs, and APFS all take
// 255, and 128 leaves room for the temporary-name prefix the backend adds.
const (
	MaxKeyLen      = 1024
	MaxSegmentLen  = 128
	generatedBytes = 16
)

// ValidateKey reports whether a store will address key.
//
// The grammar is deliberately narrower than "legal filename": relative,
// /-separated segments, each starting with an alphanumeric and continuing
// with alphanumerics, dot, dash, and underscore. That one rule eliminates
// the entire category — absolute paths, ".." traversal, "." hidden files
// and dot-dot itself, backslash as a sneaky second separator, empty
// segments, whitespace, and control characters — instead of a denylist
// that misses next year's variant. The no-leading-dot rule also protects
// the filesystem backend's ".meta" sidecar tree from key collisions.
//
// Keys are app-owned (see the package doc), so validation is the whole
// safety story on the name side, and it runs on every operation, not only
// on Put: a key that reached the system some other way is refused here too
// rather than trusted because it looked familiar.
func ValidateKey(key string) error {
	switch {
	case key == "":
		return fmt.Errorf("%w: key is empty", ErrKeyInvalid)
	case len(key) > MaxKeyLen:
		return fmt.Errorf("%w: %q is %d bytes, over the %d limit", ErrKeyInvalid, key, len(key), MaxKeyLen)
	case strings.ContainsRune(key, '\\'):
		return fmt.Errorf("%w: %q contains a backslash", ErrKeyInvalid, key)
	}
	for _, seg := range strings.Split(key, "/") {
		switch {
		case seg == "":
			return fmt.Errorf("%w: %q has an empty path segment", ErrKeyInvalid, key)
		case len(seg) > MaxSegmentLen:
			return fmt.Errorf("%w: segment %q of %q is over the %d limit", ErrKeyInvalid, seg, key, MaxSegmentLen)
		case !isAlphaNum(seg[0]):
			return fmt.Errorf("%w: segment %q of %q must start with an alphanumeric", ErrKeyInvalid, seg, key)
		}
		for i := 1; i < len(seg); i++ {
			if !isNameByte(seg[i]) {
				return fmt.Errorf("%w: %q contains byte %q", ErrKeyInvalid, key, seg[i])
			}
		}
	}
	return nil
}

// GenerateKey returns a fresh key: 32 hex characters from the
// crypto-strength generator, optionally below a validated prefix.
//
// Hex rather than a denser alphabet because a key doubles as a filename,
// a log line, and a URL segment, and hex survives all three without
// encoding rules to remember. Random rather than content-derived because
// content addressing (deduplication) is not a promise this package makes:
// a key is an address, not an identity.
func GenerateKey(prefix string) (string, error) {
	var b [generatedBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("blob: generate key: %w", err)
	}
	key := hex.EncodeToString(b[:])
	if prefix == "" {
		return key, nil
	}
	if err := ValidateKey(prefix); err != nil {
		return "", err
	}
	key = prefix + "/" + key
	if len(key) > MaxKeyLen {
		return "", fmt.Errorf("%w: prefix %q leaves no room for a generated key", ErrKeyInvalid, prefix)
	}
	return key, nil
}

func isAlphaNum(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}

func isNameByte(c byte) bool {
	return isAlphaNum(c) || c == '.' || c == '-' || c == '_'
}
