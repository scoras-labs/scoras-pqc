import org.postgresql.ds.PGSimpleDataSource

// A literal where a function takes the password.
val orders = PGSimpleDataSource().apply {
    user = "app"
    setPassword("k7Qm2xWp9LrT")
}
