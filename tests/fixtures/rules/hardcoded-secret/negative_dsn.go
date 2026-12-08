package store

import "os"

// must not fire: no password in the address, and one read at runtime
const audit = "host=/var/run/postgresql dbname=audit sslmode=verify-full"

var orders = "app:" + os.Getenv("DB_PASSWORD") + "@tcp(db.example.com:3306)/orders"
