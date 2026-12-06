// Fixtures for shared injection-more rules in Go (coverage wave 3).
package injectionmore

import (
	"archive/zip"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
)

func Search(w http.ResponseWriter, r *http.Request) {
	pattern := r.URL.Query().Get("q")
	// ruleid: aise.generic.redos.tainted-regex
	re := regexp.MustCompile(pattern)
	_ = re.MatchString("haystack")
}

func Login(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	// ruleid: aise.generic.logi.tainted-log
	log.Print("Login attempt for " + user)
}

func SaveUpload(header *multipart.FileHeader) error {
	// ruleid: aise.generic.upload.client-file-name
	return os.WriteFile(filepath.Join("/uploads", header.Filename), []byte{}, 0644)
}

func Unzip(reader *zip.ReadCloser, dest string) error {
	for _, file := range reader.File {
		// ruleid: aise.generic.path.zip-slip
		target := filepath.Join(dest, file.Name)
		_ = target
	}
	return nil
}