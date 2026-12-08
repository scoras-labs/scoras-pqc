package com.example.backoffice

import okhttp3.Credentials
import org.postgresql.ds.PGSimpleDataSource

/** Clients of the back office. */
object Clients {
    val reports = PGSimpleDataSource().apply {
        setUrl("jdbc:postgresql://replica.example.com:5432/backoffice?user=reports&password=vY2RM7ntKSF2")
        loginTimeout = 10
    }

    val ledger = PGSimpleDataSource().apply {
        setUrl("jdbc:postgresql://db.example.com:5432/backoffice")
        user = "app"
        setPassword("dte3hS8krqpF")
    }

    val archive = PGSimpleDataSource().apply {
        setUrl(System.getenv("ARCHIVE_URL"))
        setPassword(System.getenv("ARCHIVE_PASSWORD"))
    }

    fun partnerHeader(): String = Credentials.basic("backoffice", "8DeUAApftqxS")

    fun passwordIsLongEnough(password: String) = password.length >= 12
}
