/* FlashDB-Konfiguration fuer bcon_core.
 * Geraet (ESP32): FAL-Modus ueber die ESP-Partition BCON_FAL_PARTITION (Standard "flashdb").
 * Geraet mit -DBCON_FDB_DATEI (19.10.2026, z. B. T-Beam ohne eigene Partition): Dateimodus im Dateisystem
 * (LittleFS ueber VFS), je Datenbank ein Verzeichnis.
 * PC (native Tests): Dateimodus, POSIX (gcc) bzw. libc (MSVC). */
#ifndef _FDB_CFG_H_
#define _FDB_CFG_H_

#define FDB_USING_KVDB
#define FDB_USING_TSDB

#if defined(ESP_PLATFORM) && !defined(BCON_FDB_DATEI)
#define FDB_USING_FAL_MODE
#elif defined(_WIN32)
#define FDB_USING_FILE_LIBC_MODE
#else
#define FDB_USING_FILE_POSIX_MODE
#endif

/* NOR-Flash: bitweise programmierbar */
#define FDB_WRITE_GRAN 1

#ifdef __cplusplus
extern "C" {
#endif
void bcon_fdb_print(const char *fmt, ...);
#ifdef __cplusplus
}
#endif
#define FDB_PRINT(...) bcon_fdb_print(__VA_ARGS__)

/* #define FDB_DEBUG_ENABLE */

#endif /* _FDB_CFG_H_ */
