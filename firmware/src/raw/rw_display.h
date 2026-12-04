// ============================================================
// ROADWATCH SCREEN  — WaveShare ESP32-S3-LCD-1.47 (ST7789, 172x320)
// ============================================================
//
// Included after rw_link.h (inside the same anonymous namespace). Draws into
// a full-frame canvas (110 KB, lands in PSRAM) and pushes it in one go, so
// there's no flicker. Layout, portrait:
//
//   0-155   hero: strongest recent hit, police > fleet > Flock; whole panel
//           in the category colour — name, label, signal bar, RSSI, trend
//   158-285 recent hits (last 10 min, newest first)
//   288-319 status: uptime + radio rates, "B linked / C linked", phone / SD
#if RW_DISPLAY

// Pins from Waveshare's ESP32-S3-LCD-1.47 wiki.
#define RW_LCD_MOSI 45
#define RW_LCD_SCLK 40
#define RW_LCD_CS   42
#define RW_LCD_DC   41
#define RW_LCD_RST  39
#define RW_LCD_BL   48
#define RW_LCD_W    172
#define RW_LCD_H    320

#define RW_VIEW_SLOTS  16
#define RW_HERO_MS     15000    // a hit owns the hero panel this long
#define RW_LIST_MS     600000   // recent list covers 10 minutes
#define RW_LIST_ROWS   5
#define RW_DRAW_MS     250      // redraw no faster than this when something changed
#define RW_IDLE_DRAW_MS 1000    // ...and at least this often, for the ages

#define RW_RGB565(r, g, b) (uint16_t)((((r) & 0xF8) << 8) | (((g) & 0xFC) << 3) | ((b) >> 3))
static const uint16_t RW_COL_POLICE = RW_RGB565(30, 90, 255);
static const uint16_t RW_COL_FLEET  = RW_RGB565(255, 160, 0);
static const uint16_t RW_COL_FLOCK  = RW_RGB565(230, 0, 190);
static const uint16_t RW_COL_LOW    = RW_RGB565(90, 90, 90);
static const uint16_t RW_COL_IDLE   = RW_RGB565(18, 22, 26);
static const uint16_t RW_COL_DIM    = RW_RGB565(110, 110, 110);
static const uint16_t RW_COL_OK     = RW_RGB565(0, 200, 80);
static const uint16_t RW_COL_BAD    = RW_RGB565(220, 40, 40);

struct RwView {
  bool     used;
  char     m[18];
  char     l[21];
  int8_t   c;
  char     s;
  char     b;
  int16_t  r;
  int16_t  t;
  uint32_t seen;
};
static RwView          rwView[RW_VIEW_SLOTS];
static Adafruit_ST7789* rwTft    = nullptr;
static GFXcanvas16*     rwCanvas = nullptr;
static bool            rwViewDirty = true;
static uint32_t        rwDrawAt    = 0;

static void rwDisplayNote(const RwHit& h) {
  const uint32_t now = millis();
  // Reuse this MAC's slot, else a free one, else evict the oldest
  // low-priority entry, else the oldest of all.
  int slot = -1, freeSlot = -1, oldLow = -1, oldAny = -1;
  for (int i = 0; i < RW_VIEW_SLOTS; i++) {
    const RwView& e = rwView[i];
    if (!e.used) { if (freeSlot < 0) freeSlot = i; continue; }
    if (strcmp(e.m, h.m) == 0) { slot = i; break; }
    if (oldAny < 0 || now - e.seen > now - rwView[oldAny].seen) oldAny = i;
    if (e.c == RW_LOW && (oldLow < 0 || now - e.seen > now - rwView[oldLow].seen)) oldLow = i;
  }
  if (slot < 0) slot = (freeSlot >= 0) ? freeSlot : (oldLow >= 0) ? oldLow : oldAny;
  RwView& v = rwView[slot];
  v.used = true;
  strlcpy(v.m, h.m, sizeof(v.m));
  strlcpy(v.l, h.l[0] ? h.l : "Unknown", sizeof(v.l));
  v.c = h.c; v.s = h.s; v.b = h.b; v.r = h.r; v.t = h.t;
  v.seen = now;
  rwViewDirty = true;
}

static uint16_t rwCatColor(int8_t c) {
  return (c == RW_POLICE) ? RW_COL_POLICE : (c == RW_FLEET) ? RW_COL_FLEET
       : (c == RW_FLOCK)  ? RW_COL_FLOCK  : RW_COL_LOW;
}
static const char* rwCatName(int8_t c) {
  return (c == RW_POLICE) ? "POLICE" : (c == RW_FLEET) ? "FLEET"
       : (c == RW_FLOCK)  ? "FLOCK"  : "OTHER";
}

static void rwFmtAge(char* out, size_t cap, uint32_t ms) {
  const uint32_t s = ms / 1000;
  if (s < 60) snprintf(out, cap, "%lus", (unsigned long)s);
  else        snprintf(out, cap, "%lum", (unsigned long)(s / 60));
}

static void rwPrintClipped(GFXcanvas16* g, const char* s, size_t maxChars) {
  char buf[24];
  const size_t n = min(maxChars, sizeof(buf) - 1);
  strlcpy(buf, s, n + 1);
  g->print(buf);
}

// Strongest recent hit, most urgent category first. Low priority never takes
// the hero panel — it only appears in the recent list.
static const RwView* rwHero(uint32_t now) {
  const RwView* best = nullptr;
  for (int i = 0; i < RW_VIEW_SLOTS; i++) {
    const RwView& v = rwView[i];
    if (!v.used || v.c == RW_LOW || now - v.seen > RW_HERO_MS) continue;
    if (!best || v.c < best->c || (v.c == best->c && v.r > best->r)) best = &v;
  }
  return best;
}

static void rwDrawHero(GFXcanvas16* g, const RwView* h, uint32_t now) {
  if (!h) {
    g->fillRect(0, 0, RW_LCD_W, 156, RW_COL_IDLE);
    g->setTextColor(RW_COL_OK);
    g->setTextSize(3);
    g->setCursor(8, 40);
    g->print("CLEAR");
    g->setTextSize(1);
    g->setTextColor(RW_COL_DIM);
    g->setCursor(8, 80);
    g->print("Wi-Fi A+C, BLE B");
    return;
  }
  const uint16_t bg = rwCatColor(h->c);
  const uint16_t fg = (h->c == RW_FLEET) ? ST77XX_BLACK : ST77XX_WHITE;
  g->fillRect(0, 0, RW_LCD_W, 156, bg);
  g->setTextColor(fg);

  g->setTextSize(3);
  g->setCursor(8, 8);
  g->print(rwCatName(h->c));

  g->setTextSize(2);
  g->setCursor(8, 40);
  rwPrintClipped(g, h->l, 13);

  // Signal bar: 10 segments over -95..-40 dBm.
  const int segs = constrain((h->r + 95) * 10 / 55, 0, 10);
  for (int i = 0; i < 10; i++) {
    const int x = 6 + i * 16;
    if (i < segs) g->fillRect(x, 64, 14, 22, fg);
    else          g->drawRect(x, 64, 14, 22, fg);
  }

  char buf[32];
  g->setCursor(8, 94);
  snprintf(buf, sizeof(buf), "%d dBm", h->r);
  g->print(buf);

  g->setCursor(8, 116);
  g->print(h->t >= 3 ? "CLOSER" : h->t <= -3 ? "AWAY" : "STEADY");

  char age[8];
  rwFmtAge(age, sizeof(age), now - h->seen);
  g->setTextSize(1);
  g->setCursor(8, 142);
  snprintf(buf, sizeof(buf), "%s ago  %s  board %c", age, h->s == 'w' ? "WiFi" : "BLE", h->b);
  g->print(buf);
}

static void rwDrawList(GFXcanvas16* g, uint32_t now) {
  g->setTextSize(1);
  g->setTextColor(RW_COL_DIM);
  g->setCursor(6, 160);
  g->print("RECENT");

  // Important hits first (newest first), then low priority fills what's left,
  // so a street full of doorbells can't push a police hit off the list.
  bool shown[RW_VIEW_SLOTS] = {false};
  for (int row = 0; row < RW_LIST_ROWS; row++) {
    int pick = -1;
    for (int i = 0; i < RW_VIEW_SLOTS; i++) {
      const RwView& v = rwView[i];
      if (!v.used || shown[i] || now - v.seen > RW_LIST_MS) continue;
      if (pick < 0) { pick = i; continue; }
      const bool vLow = (v.c == RW_LOW), pLow = (rwView[pick].c == RW_LOW);
      if ((pLow && !vLow) || (vLow == pLow && v.seen > rwView[pick].seen)) pick = i;
    }
    if (pick < 0) break;
    shown[pick] = true;
    const RwView& v = rwView[pick];
    const int y = 174 + row * 22;
    g->fillRect(6, y, 8, 12, rwCatColor(v.c));
    g->setTextColor(v.c == RW_LOW ? RW_COL_DIM : ST77XX_WHITE);
    g->setCursor(18, y + 2);
    rwPrintClipped(g, v.l, 14);
    char buf[12];
    snprintf(buf, sizeof(buf), "%d", v.r);
    g->setCursor(108, y + 2);
    g->print(buf);
    rwFmtAge(buf, sizeof(buf), now - v.seen);
    g->setTextColor(RW_COL_DIM);
    g->setCursor(140, y + 2);
    g->print(buf);
  }
}

// BOOT-button mark (rw_survey.h): a banner over the bottom of the hero panel
// so you can see the press registered, from either board.
#define RW_MARK_SHOW_MS 3000
static uint32_t rwMarkUntil = 0;
static char     rwMarkText[20] = "";

static void rwDisplayMark(char board, int k) {
  snprintf(rwMarkText, sizeof(rwMarkText), "MARK %d (%c)", k, board);
  rwMarkUntil = millis() + RW_MARK_SHOW_MS;
  rwViewDirty = true;
}

static void rwDrawMark(GFXcanvas16* g, uint32_t now) {
  if ((int32_t)(rwMarkUntil - now) <= 0) return;
  g->fillRect(0, 120, RW_LCD_W, 32, ST77XX_WHITE);
  g->setTextColor(ST77XX_BLACK);
  g->setTextSize(2);
  g->setCursor(8, 128);
  g->print(rwMarkText);
}

// Coloured words on one row: green when ok, red when not.
struct RwStatusItem { const char* name; bool ok; };
static void rwDrawItems(GFXcanvas16* g, int y, const RwStatusItem* items, size_t n) {
  int x = 6;
  for (size_t i = 0; i < n; i++) {
    g->setTextColor(items[i].ok ? RW_COL_OK : RW_COL_BAD);
    g->setCursor(x, y);
    g->print(items[i].name);
    x += (strlen(items[i].name) + 2) * 6;
  }
}

static void rwDrawStatus(GFXcanvas16* g, uint32_t now) {
  g->drawFastHLine(0, 286, RW_LCD_W, RW_COL_DIM);
  g->setTextSize(1);
  g->setTextColor(RW_COL_DIM);
  char buf[40];
  const uint32_t s = now / 1000;
  // Uptime, then radio activity per 2 s: A's Wi-Fi frames ("w"), board B's
  // BLE adverts ("b") and board C's Wi-Fi frames ("c"). A 0 while linked
  // means that board's radio hears nothing. No channel number: A sweeps
  // channels, so any redraw period samples an arbitrary one.
  char bAd[8] = "--", cFr[8] = "--";
  if (rwPeerRate('B') >= 0) snprintf(bAd, sizeof(bAd), "%d", rwPeerRate('B'));
  if (rwPeerRate('C') >= 0) snprintf(cFr, sizeof(cFr), "%d", rwPeerRate('C'));
  snprintf(buf, sizeof(buf), "%lu:%02lu:%02lu w%lu b%s c%s",
           (unsigned long)(s / 3600), (unsigned long)(s / 60 % 60), (unsigned long)(s % 60),
           (unsigned long)rwFrRate, bAd, cFr);
  g->setCursor(6, 289);
  g->print(buf);

  const bool bUp = rwPeerAlive('B'), cUp = rwPeerAlive('C');
  const RwStatusItem links[] = {
    {bUp ? "B linked" : "B lost", bUp},
    {cUp ? "C linked" : "C lost", cUp},
  };
  rwDrawItems(g, 299, links, sizeof(links) / sizeof(links[0]));
  const RwStatusItem local[] = {
    {"PHONE", fyNusConnected > 0},
    {"SD", rwLogOpen()},
  };
  rwDrawItems(g, 310, local, sizeof(local) / sizeof(local[0]));
}

static void rwDisplayBegin() {
  pinMode(RW_LCD_BL, OUTPUT);
  digitalWrite(RW_LCD_BL, HIGH);
  SPI.begin(RW_LCD_SCLK, -1, RW_LCD_MOSI, RW_LCD_CS);
  rwTft = new Adafruit_ST7789(&SPI, RW_LCD_CS, RW_LCD_DC, RW_LCD_RST);
  // For a 172-wide panel the library centres it in the 240-wide ST7789 RAM,
  // i.e. the 34-px column offset these panels need.
  rwTft->init(RW_LCD_W, RW_LCD_H);
  rwTft->setRotation(0);
  rwTft->setSPISpeed(40000000);
  rwTft->fillScreen(ST77XX_BLACK);

  rwCanvas = new GFXcanvas16(RW_LCD_W, RW_LCD_H);
  if (!rwCanvas->getBuffer()) {
    delete rwCanvas;
    rwCanvas = nullptr;
    dualPrintln("[roadwatch] screen: no memory for frame buffer — display off");
    return;
  }
  dualPrintf("[roadwatch] screen up (psram=%s)\n", psramFound() ? "yes" : "NO");
}

static void rwDisplayTick() {
  if (!rwCanvas) return;
  const uint32_t now = millis();
  const uint32_t gap = now - rwDrawAt;
  if (gap < RW_DRAW_MS || (!rwViewDirty && gap < RW_IDLE_DRAW_MS)) return;
  rwDrawAt = now;
  rwViewDirty = false;

  rwCanvas->fillScreen(ST77XX_BLACK);
  rwDrawHero(rwCanvas, rwHero(now), now);
  rwDrawMark(rwCanvas, now);
  rwDrawList(rwCanvas, now);
  rwDrawStatus(rwCanvas, now);
  rwTft->drawRGBBitmap(0, 0, rwCanvas->getBuffer(), RW_LCD_W, RW_LCD_H);
}

#else
static inline void rwDisplayBegin() {}
static inline void rwDisplayTick() {}
static inline void rwDisplayMark(char, int) {}
#endif
