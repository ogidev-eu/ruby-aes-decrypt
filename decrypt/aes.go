package decrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

func parseCredentialsString(targetCredentialsString string) ([]byte, []byte, []byte, error) {
	parts := strings.Split(targetCredentialsString, "--")
	if len(parts) != 3 {
		return nil, nil, nil, fmt.Errorf("invalid credentials format")
	}

	var ciphertext, iv, tag []byte
	var err error
	ciphertext, err = base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, nil, err
	}
	iv, err = base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, nil, err
	}
	tag, err = base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, nil, err
	}

	return ciphertext, iv, tag, nil
}

func hexKeyToByte(masterKey string) ([]byte, error) {
	key, err := hex.DecodeString(masterKey)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func aesDecrypt(key, iv, ciphertext, tag []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	aesGcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	combined := append(ciphertext, tag...)

	plaintext, err := aesGcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func AES(targetCredentialsString, key string) (string, error) {
	hexKey, err := hexKeyToByte(key)
	if err != nil {
		return "", err
	}
	ciphertext, iv, tag, err := parseCredentialsString(targetCredentialsString)
	if err != nil {
		return "", err
	}

	decryptedCredentials, err := aesDecrypt(hexKey, iv, ciphertext, tag)
	if err != nil {
		return "", err
	}
	if len(decryptedCredentials) < 4 {
		return "", fmt.Errorf("decrypted credentials invalid format")
	}

	//First byte Marshal major, e.g., x04
	//Second byte Marshal minor, e.g., x08
	//Third byte Marshal encoding, e.g., x22 (String)
	//Fourth byte Marshal length of content.
	//If length 0x01 to 0x03 -> size more than 122, next N bytes are length too

	bytesToSkip := 4

	switch decryptedCredentials[3] {
	case 0x01, 0x02, 0x03:
		bytesToSkip += int(decryptedCredentials[3])
	default:

	}

	if len(decryptedCredentials) < bytesToSkip {
		return "", fmt.Errorf("decrypted credentials truncated header")
	}

	return decryptedCredentials[bytesToSkip:], nil
}
