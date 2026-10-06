/* FAL-Konfiguration fuer bcon_core: ein Flash-Geraet = eine ESP-Partition (BCON_FAL_PARTITION).
 * Die Aufteilung in FlashDB-Bereiche liefert das Projekt in include/bcon_fal_table.h:
 *   #define BCON_FAL_PART_TABLE { {FAL_PART_MAGIC_WORD, "kv", BCON_FAL_DEV, 0, 128 * 1024, 0}, ... }
 * Offsets relativ zum Anfang der ESP-Partition. */
#ifndef _FAL_CFG_H_
#define _FAL_CFG_H_

#define FAL_PART_HAS_TABLE_CFG
#define BCON_FAL_DEV "bconflash"
#ifndef BCON_FAL_PARTITION
#define BCON_FAL_PARTITION "flashdb"
#endif

extern struct fal_flash_dev bcon_flash_dev;
#define FAL_FLASH_DEV_TABLE { &bcon_flash_dev, }

#include "bcon_fal_table.h"
#define FAL_PART_TABLE BCON_FAL_PART_TABLE

#endif /* _FAL_CFG_H_ */
