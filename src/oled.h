// Optional status display: SSD1306, 128x32, I2C. Compiled in only with -DOLED_ENABLED
// (see the esp32dev-oled environment in platformio.ini). Everything here runs in the Arduino
// loop task, never in the DNS task: a full frame takes ~10 ms on the I2C bus.
#pragma once
#ifdef OLED_ENABLED
#include <Arduino.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

#ifndef OLED_SDA
#define OLED_SDA 21
#endif
#ifndef OLED_SCL
#define OLED_SCL 22
#endif
#ifndef OLED_ADDR
#define OLED_ADDR 0x3C
#endif
// Switch the display off after this many seconds; the BOOT button wakes it again.
// 0 = always on (the text is shifted by a few pixels every minute against burn-in).
#ifndef OLED_TIMEOUT_S
#define OLED_TIMEOUT_S 0
#endif
#ifndef OLED_WAKE_PIN
#define OLED_WAKE_PIN 0
#endif

struct OledData {
  uint32_t ip, blocked, allowed, domains, upS, resumeInS;
  int rssi;
  bool wifiOk, blockingOn;
};

static Adafruit_SSD1306 oled(128, 32, &Wire, -1);
static bool oledOk = false, oledOn = true;
static uint32_t oledWakeAt = 0;

static void oledInit() {
  Wire.begin(OLED_SDA, OLED_SCL);
  Wire.setClock(400000);
  oledOk = oled.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR, true, false);   // false: Wire is already started
  if (!oledOk) { Serial.println("[oled] display not found (check wiring / OLED_ADDR)"); return; }
  oled.setTextSize(1);
  oled.setTextColor(SSD1306_WHITE);
  oled.clearDisplay();
  oled.setCursor(0, 0);
  oled.print(BRAND_NAME);
  oled.setCursor(0, 12);
  oled.print("starting...");
  oled.display();
  oledWakeAt = millis();
}

// 1234 -> "1234", 12345 -> "12.3k", 1234567 -> "1.2M"
static void oledCount(char* out, size_t n, uint32_t v) {
  if (v < 10000)        snprintf(out, n, "%lu", (unsigned long)v);
  else if (v < 1000000) snprintf(out, n, "%lu.%luk", (unsigned long)(v / 1000), (unsigned long)((v % 1000) / 100));
  else                  snprintf(out, n, "%lu.%luM", (unsigned long)(v / 1000000), (unsigned long)((v % 1000000) / 100000));
}

static void oledWake() {
  if (!oledOk) return;
  oledWakeAt = millis();
  if (!oledOn) { oled.ssd1306_command(SSD1306_DISPLAYON); oledOn = true; }
}

// Call about once per second.
static void oledUpdate(const OledData& d) {
  if (!oledOk) return;
  const uint32_t now = millis();
#if OLED_TIMEOUT_S > 0
  if (oledOn && now - oledWakeAt >= (uint32_t)OLED_TIMEOUT_S * 1000UL) {
    oled.ssd1306_command(SSD1306_DISPLAYOFF);
    oledOn = false;
  }
#endif
  if (!oledOn) return;

  const int x = (now / 60000UL) % 4;            // burn-in protection: lines stay <= 20 chars
  char l[48], a[12], b[12];
  oled.clearDisplay();

  // line 1: IP address (where the dashboard lives)
  oled.setCursor(x, 0);
  if (d.wifiOk) oled.print(IPAddress(d.ip).toString());
  else          oled.print("WiFi down");

  // line 2: counters
  oledCount(a, sizeof(a), d.blocked);
  oledCount(b, sizeof(b), d.allowed);
  snprintf(l, sizeof(l), "Blk %s Ok %s", a, b);
  oled.setCursor(x, 8);
  oled.print(l);

  // line 3: share of blocked queries and signal strength
  const uint64_t total = (uint64_t)d.blocked + d.allowed;
  if (total) snprintf(l, sizeof(l), "Blocked %u%%  %ddBm", (unsigned)((uint64_t)d.blocked * 100 / total), d.rssi);
  else       snprintf(l, sizeof(l), "Blocked --%%  %ddBm", d.rssi);
  oled.setCursor(x, 16);
  oled.print(l);

  // line 4: state, most important first
  oled.setCursor(x, 24);
  if (!d.blockingOn) {
    if (d.resumeInS) snprintf(l, sizeof(l), "PAUSED %um left", (unsigned)((d.resumeInS + 59) / 60));
    else             snprintf(l, sizeof(l), "PAUSED");
  } else if (!d.domains) {
    snprintf(l, sizeof(l), "NO BLOCKLIST");
  } else {
    const uint32_t days = d.upS / 86400, hrs = (d.upS / 3600) % 24, mins = (d.upS / 60) % 60;
    oledCount(a, sizeof(a), d.domains);
    if (days) snprintf(l, sizeof(l), "Up %lud%02luh %s dom", (unsigned long)days, (unsigned long)hrs, a);
    else      snprintf(l, sizeof(l), "Up %luh%02lum %s dom", (unsigned long)hrs, (unsigned long)mins, a);
  }
  oled.print(l);
  oled.display();
}
#endif  // OLED_ENABLED
