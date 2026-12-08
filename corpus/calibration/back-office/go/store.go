// Package store opens the databases of the back office.
package store

import (
	"database/sql"
	"os"
)

const ordersDSN = "app:J8zsC4FHK6rd@tcp(db.example.com:3306)/orders?parseTime=true"

// Reports opens the replica that the reports read.
func Reports() (*sql.DB, error) {
	return sql.Open("postgres", "host=replica.example.com user=reports password=6Txg8TEALKJ3 dbname=backoffice sslmode=require")
}

// Orders opens the database of the orders.
func Orders() (*sql.DB, error) {
	return sql.Open("mysql", ordersDSN)
}

// Archive takes its address, with the credentials, from the environment.
func Archive() (*sql.DB, error) {
	return sql.Open("postgres", os.Getenv("ARCHIVE_DSN"))
}

// Audit connects as the user of the process: no password in the address.
func Audit() (*sql.DB, error) {
	return sql.Open("postgres", "host=/var/run/postgresql dbname=audit sslmode=disable")
}
