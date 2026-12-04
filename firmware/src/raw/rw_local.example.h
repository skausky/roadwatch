// Copy to rw_local.h (gitignored) and list fixed sites you pass every day: a
// business's Peplink, a known home Cradlepoint. They're still logged to serial
// and SD, but never sent to the phone or the buzzer.
#pragma once
#define RW_LOCAL_IGNORE_MACS \
  {0x00, 0x00, 0x00, 0x00, 0x00, 0x01},   /* example: shop router on my commute */

// Your own devices to watch for (shown as low-priority "Watchlist device").
#define RW_LOCAL_TARGET_MACS \
  {0x00, 0x00, 0x00, 0x00, 0x00, 0x02},   /* example: my own camera */
