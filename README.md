# xmip-core-transport-db2

IBM DB2 over the Distributed Relational Database Architecture (DRDA) on the Transmission Control Protocol (TCP): one row of a query is one Stream. A Receive Location runs its query and hands each row up, consuming it by its `accept` statement once the runtime has accepted it; a Send Location inserts the Stream as one column of one row. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport). A transport only: DB2 is never a Xmip Storage server.

The transport is every SQL technology's, `transport::sql::SqlTransport`, over this crate's `Db2` wire (ADR-0044, amendment 2026-11-13): the query and its rows, the `accept` statement, the INSERT a send writes, the connections kept per server and database (`transport::Pool`), the settings. What is DB2's own is here: its dialect, the port 50000, the Transport Layer Security (TLS) a connection is guarded by, and DRDA, both halves (`accept_one` serves the far end). Rows are artifacts and this transport claims none of them (ADR-0024).

## The wire

DRDA, The Open Group's, Version 5: Data Stream Structure (DSS) framing, Distributed Data Management (DDM) commands and replies, rows in the Formatted Data Object Content Architecture (FD:OCA). Pure Rust; no IBM client library and no Open Database Connectivity (ODBC) driver. A server listens on port 50000 unless the address names another.

- **Login**: `EXCSAT` (SQL application manager level 11, Unicode manager 1208), `ACCSEC`, `SECCHK` and `ACCRDB`, the client's numbers in Intel order (`QTDSQLX86`) and its strings in UTF-8. DDM names travel in the Extended Binary Coded Decimal Interchange Code (EBCDIC), code page 500, as DB2's own clients send them.
- **Security mechanism 3** (`USRIDPWD`): a user ID and a password, the password as it is. A server that refuses mechanism 3 is told so: its authentication must be `SERVER`, the default.
- **Statements**: dynamic SQL in the package every DB2 database binds, `NULLID.SYSSH200`. A query is `PRPSQLSTT`, `SQLSTT` and `OPNQRY` in one chain, continued with `CNTQRY` under the limited block protocol, then committed; a statement is `EXCSQLIMM` with `RDBCMM` chained behind it. DRDA has no autocommit, so every call ends its own unit of work.

## Acknowledgement

`accept` is every SQL technology's (`transport::sql::accept`; [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport)'s README). On DB2 it is a statement, `DELETE FROM inbox WHERE id = ?` or an `UPDATE` of a status column, with the row's name in place of `?`, written as DB2's string literal; it runs on the connection kept for the server and database, and is committed.

## The column

The SQL it writes and its far end reads is DB2's as [xmip-core-library-sql](https://github.com/xmip-io/xmip-core-library-sql) writes it (`sql::DB2`): `"…"` identifiers, `'…'` literals with the quote doubled, bytes as the binary string constant `BX'…'`. A constant holds at most 32 672 bytes, so a longer value goes as its pieces concatenated, `CLOB('…') || CLOB('…')` or `BLOB(BX'…') || …`, up to the 2 097 152 bytes a DB2 statement holds: about 1 MB of binary payload, 2 MB of text.

The table and column of a send target are always quoted, so they name what the catalog holds: DB2 folds a bare name to upper case, and a table created as `inbox` is `INBOX/PAYLOAD` in a target. A target is `db2://host:port/<database>/<table>/<column>`, `host:port/<database>/<table>/<column>` or `<table>/<column>`. The origin URI carries what the row knew, `db2://server/orders?row=41`.

The payload column holds bytes unless the Location declares otherwise (ADR-0038). `column = "binary"`, the default, writes every Stream as a binary constant and reads a value back only as hex digits: what a `VARBINARY`, `BINARY` or `FOR BIT DATA` column comes back as here, and what `HEX(…)` answers. `column = "text"` decodes the Stream strictly in its `encoding` and writes it as a string literal. A value read back is text: characters as UTF-8, numbers in their decimal form, dates and times as the server spells them. A large object (`BLOB`, `CLOB`), a graphic string or a decimal float is refused with what to do: name it in the query as `CAST(payload AS VARBINARY(32672))` or `VARCHAR(…)`.

## Security

- **The wire.** On receive, where a Receive Location queries as a client, and on send: Xmip's TLS ([xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls), ADR-0033) where `tls = true`, from the first byte to the server's TLS port (`SSL_SVCENAME`), the server's certificate checked against the operating system's trust store for `tls_name` or the address's host (`transport::sql::client_tls`). The service links the `tls` feature; a build without it refuses `tls = true` in words. `tls` is off by default, and then the wire, the password with it, is in the clear: a Location that crosses a network says `tls = true`.
- **What it presents** (`Configured::FRAMES`: a login and a TLS client certificate; ADR-0019 clause 3, amendments 2026-12-03 and 2026-12-04):
  - a password by mechanism 3, for the `user` setting or the user a Party's `password` identity names: the Location's own `secret` or its Party's, said by [xmip-core-authenticate-password](https://github.com/xmip-io/xmip-core-authenticate-password), which the service links wherever it links db2 (ADR-0019, amendment 2026-12-05);
  - in the TLS, a client certificate where the server asks for one: a Party's `mutual-tls` identity ([xmip-core-authenticate-mutual-tls](https://github.com/xmip-io/xmip-core-authenticate-mutual-tls)) or Xmip's own, by that module's presenter, which the service links wherever it links db2 (ADR-0019, amendment 2026-12-05).
- **Not spoken yet.** Nothing open problem 278 lists for it. The mechanisms that encrypt the password inside DRDA (`EUSRIDPWD`, 9) are left out on purpose: they key the Data Encryption Standard (DES) or the Advanced Encryption Standard (AES) with an anonymous Diffie-Hellman exchange that authenticates neither side, and IBM marks the server's `SERVER_ENCRYPT` deprecated in favor of TLS.

## The declaration

`src/declaration.rs` declares the settings and the scheme `db2`, which its wire hands `transport::sql`'s `Configured`; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). All but `tls` are the capability's, declared once for every SQL Location (`transport::sql`, `transport::TLS_NAME`); `tls`, TLS from the first byte, is DB2's own, read by `configured::wire`.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `database` | both | required | the database logged in to, and a target's where it names none |
| `user` | both | required | the user logged in as |
| `query` | receive | `SELECT id, payload FROM inbox ORDER BY id` | the SELECT a receive runs, row name first and Stream last |
| `accept` | receive | required unless `query_consumes` | the statement consuming a row once its cycle accepted it |
| `query_consumes` | receive | `false` | the query consumes the rows it reads, so no `accept` is needed |
| `column` | both | `binary` | what the payload column holds, `binary` or `text` |
| `encoding` | both | `utf-8` | the Unicode form of a text column's Stream |
| `timeout` | both | optional | the wait on a server stopped mid-answer, unbounded by default |
| `tls` | both | `false` | TLS from the first byte, to the server's TLS port |
| `tls_name` | both | optional | the name checked in the server's certificate, else the host |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

The tests run against the far end this crate carries (`src/session.rs`), which speaks the same DRDA subset, two rows a query block, so a client must continue a query to read it whole, and, with `--features tls`, over TLS with a certificate from the estate's self-signed provisioning. No test here runs against an IBM DB2 server.
