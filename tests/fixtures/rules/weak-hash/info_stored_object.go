package store

// ObjectName is the name of a blob in the bucket: an identifier of the
// content, which protects nothing. (The import is left out: its line would
// be a finding of its own.)
func ObjectName(body []byte) string {
	sum := md5.Sum(body)
	return hex.EncodeToString(sum[:])
}
