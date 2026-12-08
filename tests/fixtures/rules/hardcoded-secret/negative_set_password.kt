import org.postgresql.ds.PGSimpleDataSource

// must not fire: read at runtime, and a word that stands for a password
val orders = PGSimpleDataSource().apply {
    user = "app"
    setPassword(System.getenv("DB_PASSWORD"))
}
val sample = PGSimpleDataSource().apply { setPassword("changeit") }
