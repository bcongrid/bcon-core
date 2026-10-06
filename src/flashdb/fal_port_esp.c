/* FAL-Port fuer ESP32/ESP32-C3/S3 ueber esp_partition_* (nach dem ESP32-Beispiel von kaans, Apache-2.0).
 * Ein FAL-Geraet = die ESP-Partition BCON_FAL_PARTITION (Typ data, Untertyp 0x41); die Laenge kommt aus
 * der Partitionstabelle. FAL-Adressen sind relativ zum Partitionsanfang. */
#ifdef ESP_PLATFORM
#include <esp_partition.h>
#include <string.h>
#include <fal.h>

#define BCON_SECTOR 4096

static const esp_partition_t *s_part;

static int bcon_init(void)
{
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x41, BCON_FAL_PARTITION);
    if (!s_part) return -1;
    bcon_flash_dev.len = s_part->size;
    return 1;
}

static int bcon_read(long offset, uint8_t *buf, size_t size)
{
    return esp_partition_read(s_part, offset, buf, size) == ESP_OK ? (int)size : -1;
}

static int bcon_write(long offset, const uint8_t *buf, size_t size)
{
    return esp_partition_write(s_part, offset, buf, size) == ESP_OK ? (int)size : -1;
}

static int bcon_erase(long offset, size_t size)
{
    size_t n = ((size + BCON_SECTOR - 1) / BCON_SECTOR) * BCON_SECTOR;
    return esp_partition_erase_range(s_part, offset, n) == ESP_OK ? (int)size : -1;
}

struct fal_flash_dev bcon_flash_dev = {
    .name = BCON_FAL_DEV,
    .addr = 0,
    .len = 0, /* aus der Partitionstabelle (bcon_init) */
    .blk_size = BCON_SECTOR,
    .ops = {bcon_init, bcon_read, bcon_write, bcon_erase},
    .write_gran = 1,
};
#endif /* ESP_PLATFORM */
