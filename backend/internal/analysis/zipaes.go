package analysis

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/alexmullins/zip"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
)

// errAESAuth reports a WinZip AES entry whose password or data is wrong.
var errAESAuth = errors.New("mot de passe incorrect ou données altérées")

// verifyAES checks the password and the HMAC-SHA1 authentication code of a
// WinZip AES entry by streaming its encrypted bytes from the archive.
//
// The zip library can only authenticate an entry by buffering it whole in
// memory (fatal for a multi-GB memory image), and in its streaming mode the
// check never runs for deflated entries: the flate reader stops at the end
// of the compressed stream without reading the data to EOF, and AE-2 entries
// carry no CRC. Entries are therefore verified here, then opened with
// DeferAuth.
func verifyAES(ctx context.Context, ra io.ReaderAt, f *zip.File, password string) error {
	keyLen, ok := aesKeyLength(f.Extra)
	if !ok {
		// Traditional ZipCrypto (UAC's zip -P): left to 7-Zip.
		return fmt.Errorf("%w : chiffrement ZipCrypto", zip.ErrAlgorithm)
	}
	saltLen := keyLen / 2
	off, err := f.DataOffset()
	if err != nil {
		return err
	}
	size := int64(f.CompressedSize64)
	dataLen := size - int64(saltLen) - 2 - 10
	if dataLen < 0 {
		return fmt.Errorf("entrée AES tronquée")
	}
	head := make([]byte, saltLen+2)
	if _, err := ra.ReadAt(head, off); err != nil {
		return err
	}
	key, err := pbkdf2.Key(sha1.New, password, head[:saltLen], 1000, 2*keyLen+2)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(key[2*keyLen:], head[saltLen:]) != 1 {
		return errAESAuth
	}
	mac := hmac.New(sha1.New, key[keyLen:2*keyLen])
	if _, err := io.Copy(mac, active.Reader(ctx, io.NewSectionReader(ra, off+int64(saltLen)+2, dataLen))); err != nil {
		return err
	}
	code := make([]byte, 10)
	if _, err := ra.ReadAt(code, off+size-10); err != nil {
		return err
	}
	if !hmac.Equal(mac.Sum(nil)[:10], code) {
		return errAESAuth
	}
	return nil
}

// aesKeyLength reads the key size from the WinZip AES extra field (0x9901).
func aesKeyLength(extra []byte) (int, bool) {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra)
		n := int(binary.LittleEndian.Uint16(extra[2:]))
		if len(extra) < 4+n {
			break
		}
		if id == 0x9901 && n >= 7 {
			switch extra[4+4] {
			case 1:
				return 16, true
			case 2:
				return 24, true
			case 3:
				return 32, true
			}
		}
		extra = extra[4+n:]
	}
	return 0, false
}
