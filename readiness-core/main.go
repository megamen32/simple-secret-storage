package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var nameRE = regexp.MustCompile(`^herder-readiness\.[a-z0-9][a-z0-9._-]{0,63}$`)

type request struct {
	Action      string `json:"action"`
	Name        string `json:"name"`
	Value       string `json:"value"`
	Token       string `json:"token"`
	OperationID string `json:"operation_id"`
	GrantID     string `json:"grant_id"`
}

var operationRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var grantRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func create(root string, r request) (int, string, error) {
	if !nameRE.MatchString(r.Name) || (r.Action != "approve" && r.Action != "create" && r.Action != "approve-read" && r.Action != "verify-read" && r.Action != "revoke-read" && r.Action != "receipt") || (r.Action == "create" && (r.Value == "" || len(r.Value) > 4096)) {
		return 400, "", nil
	}
	if r.Action == "create" && ((r.OperationID != "" || r.GrantID != "") && (!operationRE.MatchString(r.OperationID) || !grantRE.MatchString(r.GrantID))) {
		return 400, "", nil
	}
	dir := filepath.Join(root, "readiness")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return 0, "", err
	}
	lock, err := os.OpenFile(filepath.Join(dir, r.Name+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return 0, "", err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return 0, "", err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if r.Action == "receipt" {
		if !operationRE.MatchString(r.OperationID) || !grantRE.MatchString(r.GrantID) {
			return 400, "", nil
		}
		key, err := os.ReadFile(os.Getenv("SSS_READINESS_RECEIPT_KEY_FILE"))
		if err != nil || len(key) < 32 {
			return 0, "", errors.New("receipt key unavailable")
		}
		vaultKey, err := os.ReadFile(filepath.Join(root, "key"))
		if err != nil {
			return 0, "", err
		}
		blob, err := os.ReadFile(filepath.Join(dir, r.Name+".enc"))
		if err != nil {
			return 0, "", err
		}
		bf, err := os.Open(filepath.Join(dir, r.Name+".enc"))
		if err != nil {
			return 0, "", err
		}
		err = bf.Sync()
		bf.Close()
		if err != nil {
			return 0, "", err
		}
		df, err := os.Open(dir)
		if err != nil {
			return 0, "", err
		}
		err = df.Sync()
		df.Close()
		if err != nil {
			return 0, "", err
		}
		parts := strings.SplitN(string(blob), "\n", 4)
		if len(parts) != 4 || parts[0] != "SSS-READINESS-1" || parts[1] != r.OperationID || parts[2] != r.GrantID {
			return 403, "", nil
		}
		blob = []byte(parts[3])
		if len(blob) < 28 {
			return 0, "", errors.New("invalid ciphertext")
		}
		block, err := aes.NewCipher(vaultKey)
		if err != nil {
			return 0, "", err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return 0, "", err
		}
		plain, err := gcm.Open(nil, blob[:12], append(append([]byte{}, blob[28:]...), blob[12:28]...), nil)
		if err != nil {
			return 0, "", err
		}
		commit := sha256.Sum256(plain)
		payload := strings.Join([]string{r.OperationID, r.GrantID, r.Name, hex.EncodeToString(commit[:])}, "|")
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(payload))
		return 200, hex.EncodeToString([]byte(payload)) + "." + hex.EncodeToString(mac.Sum(nil)), nil
	}
	_, itemErr := os.Stat(filepath.Join(dir, r.Name+".enc"))
	if itemErr != nil && !os.IsNotExist(itemErr) {
		return 0, "", itemErr
	}
	if (r.Action == "approve" || r.Action == "create") && itemErr == nil {
		return 409, "", nil
	}
	if (r.Action == "approve-read" || r.Action == "verify-read" || r.Action == "revoke-read") && itemErr != nil {
		return 404, "", nil
	}
	approval := filepath.Join(dir, r.Name+".approval")
	if r.Action == "approve-read" || r.Action == "verify-read" || r.Action == "revoke-read" {
		approval = filepath.Join(dir, r.Name+".read")
	}
	if r.Action == "revoke-read" {
		if err := os.Remove(approval); err != nil {
			if os.IsNotExist(err) {
				return 404, "", nil
			}
			return 0, "", err
		}
		d, err := os.Open(dir)
		if err != nil {
			return 0, "", err
		}
		err = d.Sync()
		d.Close()
		if err != nil {
			return 0, "", err
		}
		return 200, "", nil
	}
	if r.Action == "approve" || r.Action == "approve-read" {
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return 0, "", err
		}
		token := hex.EncodeToString(secret[:])
		hash := sha256.Sum256([]byte(token))
		f, err := os.OpenFile(approval, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if errors.Is(err, os.ErrExist) {
			return 409, "", nil
		}
		if err != nil {
			return 0, "", err
		}
		_, err = f.Write(hash[:])
		if err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return 0, "", err
		}
		d, err := os.Open(dir)
		if err != nil {
			return 0, "", err
		}
		err = d.Sync()
		d.Close()
		if err != nil {
			return 0, "", err
		}
		return 201, token, nil
	}
	stored, err := os.ReadFile(approval)
	if err != nil {
		if os.IsNotExist(err) {
			return 401, "", nil
		}
		return 0, "", err
	}
	hash := sha256.Sum256([]byte(r.Token))
	if subtle.ConstantTimeCompare(stored, hash[:]) != 1 {
		return 401, "", nil
	}
	if r.Action == "verify-read" {
		return 200, "", nil
	}
	if err = os.Rename(approval, approval+".used"); err != nil {
		return 0, "", err
	}
	d, err := os.Open(dir)
	if err != nil {
		return 0, "", err
	}
	err = d.Sync()
	d.Close()
	if err != nil {
		return 0, "", err
	}
	key, err := os.ReadFile(filepath.Join(root, "key"))
	if err != nil {
		return 0, "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return 0, "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(r.Value), nil)
	tagAt := len(sealed) - gcm.Overhead()
	data := append(append(nonce, sealed[tagAt:]...), sealed[:tagAt]...)
	if r.OperationID != "" {
		data = append([]byte("SSS-READINESS-1\n"+r.OperationID+"\n"+r.GrantID+"\n"), data...)
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return 0, "", err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return 0, "", err
	}
	if err = os.Link(f.Name(), filepath.Join(dir, r.Name+".enc")); errors.Is(err, os.ErrExist) {
		return 409, "", nil
	} else if err != nil {
		return 0, "", err
	}
	d, err = os.Open(dir)
	if err != nil {
		return 0, "", err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return 0, "", err
	}
	return 201, "", nil
}

func main() {
	var r request
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 8192))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil {
		fmt.Println(`{"status":400}`)
		return
	}
	status, token, err := create(os.Getenv("SSS_READINESS_ROOT"), r)
	if err != nil {
		status = 503
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": status, "token": token})
}
