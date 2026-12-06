// ============================================================
// ROAD SIGNATURES  — SSID / BLE-name rules for police, fleet and transit
// ============================================================
//
// Pure C++ (no Arduino / ESP-IDF), so test_host/ can compile it on a PC.
// The sniffer hook that feeds it lives in flockyou_promiscious.cpp.
//
// Drive 2026-10-01 showed what an SSID can tell us that an
// OUI can't:
//   - "XYPD 100 Station" / "XYPD_Family" (names changed): the police department's own
//     networks. A "<letters>PD" token is a strong agency marker, and an
//     officer's laptop or phone probing for it is a police device.
//   - "TWN Ring" on Cradlepoint 00:30:44:xx:xx:13: a village-owned vehicle
//     router. A local agency token on a fleet-vendor router is treated as
//     police (the village's other vehicles share the risk; better a false
//     blue than a missed squad).
//   - The drive's only fleet alert (Cradlepoint 00:30:44:xx:xx:12) was a Transit
//     bus: its sibling BSSID 06:30:44:xx:xx:12 beaconed "Free WIFI on Transit…".
//     Transit rules record that sibling so rw_link.h can demote the
//     Cradlepoint to low priority instead of beeping amber.
//
// Categories use the phone protocol values (RW_POLICE / RW_FLEET / RW_LOW in
// rw_link.h, which static_asserts they match).

#pragma once
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#ifndef RW_ROAD_SSID
#define RW_ROAD_SSID 1
#endif

enum : int8_t { RS_POLICE = 0, RS_FLEET = 1, RS_LOW = 3 };

enum : uint8_t {
  RS_SUB,           // case-insensitive substring
  RS_PREFIX,        // case-insensitive prefix
  RS_PREFIX_DIGIT,  // case-insensitive prefix followed by a digit ("IBR900", not "Ibrahim")
  RS_TOKEN,         // a whole alphanumeric token, case-insensitive ("city transit", not "Doctavia")
  RS_AGENCY_PD,     // an all-caps token of 3-5 letters ending in "PD" (CPD, NYPD, LAPD)
  RS_AGENCY_SO,     // an all-caps 4-letter token ending in "SO" (DCSO, CCSO, LCSO)
};

struct RoadSsidRule {
  const char* pat;      // unused for RS_AGENCY_*
  uint8_t     how;
  int8_t      cat;
  bool        probes;   // also match probe-request SSIDs and BLE names (a device's own words)
  bool        demote;   // civilian network (transit, consumer hotspot): demote the
                        // fleet router it's on (same BSSID tail) to low, with this label
  bool        fleetOui; // only when the transmitter has a fleet/police vendor prefix
  const char* label;    // phone label, <= 20 chars
};

static const RoadSsidRule road_ssid_rules[] = {
  // --- police: agency networks and in-car video default APs ---
  {"police",        RS_SUB,          RS_POLICE, true,  false, false, "Police SSID"},
  {"sheriff",       RS_SUB,          RS_POLICE, true,  false, false, "Sheriff SSID"},
  {"trooper",       RS_SUB,          RS_POLICE, true,  false, false, "Police SSID"},
  {nullptr,         RS_AGENCY_PD,    RS_POLICE, true,  false, false, "Police SSID"},
  {nullptr,         RS_AGENCY_SO,    RS_POLICE, true,  false, false, "Sheriff SSID"},
  {"watchguard",    RS_SUB,          RS_POLICE, true,  false, false, "WatchGuard video"},
  {"4RE",           RS_TOKEN,        RS_POLICE, true,  false, false, "WatchGuard 4RE"},
  {"arbitrator",    RS_SUB,          RS_POLICE, true,  false, false, "Arbitrator in-car"},
  {"mobile-vision", RS_SUB,          RS_POLICE, true,  false, false, "Mobile-Vision car"},
  {"coban",         RS_TOKEN,        RS_POLICE, true,  false, false, "Coban in-car video"},
  {"axon",          RS_TOKEN,        RS_POLICE, true,  false, false, "Axon device"},
  {"taser",         RS_SUB,          RS_POLICE, true,  false, false, "Axon TASER"},
  {"firstnet",      RS_SUB,          RS_POLICE, false, false, false, "FirstNet router"},

  // --- fleet / emergency-vehicle routers: factory-default SSIDs ---
  {"cradlepoint",   RS_SUB,          RS_FLEET,  false, false, false, "Cradlepoint router"},
  {"IBR",           RS_PREFIX_DIGIT, RS_FLEET,  false, false, false, "Cradlepoint router"},
  {"R1900",         RS_PREFIX,       RS_FLEET,  false, false, false, "Cradlepoint router"},
  {"R920",          RS_PREFIX,       RS_FLEET,  false, false, false, "Cradlepoint router"},
  {"airlink",       RS_SUB,          RS_FLEET,  false, false, false, "Sierra router"},
  {"MG90",          RS_PREFIX,       RS_FLEET,  false, false, false, "Sierra router"},
  {"XR80",          RS_PREFIX,       RS_FLEET,  false, false, false, "Sierra router"},
  {"XR90",          RS_PREFIX,       RS_FLEET,  false, false, false, "Sierra router"},
  {"RV55",          RS_PREFIX,       RS_FLEET,  false, false, false, "Sierra router"},
  {"MAX-Transit",   RS_PREFIX,       RS_FLEET,  false, false, false, "Peplink router"},
  {"MAX-BR1",       RS_PREFIX,       RS_FLEET,  false, false, false, "Peplink router"},
  {"Skyus",         RS_PREFIX,       RS_FLEET,  false, false, false, "Inseego router"},

  // --- low priority: transit and commercial fleets (shown, never beep) ---
  {"Free WIFI on",  RS_PREFIX,       RS_LOW,    false, true,  false, "Transit bus"},   // Transit
  {"transit",          RS_TOKEN,        RS_LOW,    false, true,  false, "Transit bus"},
  {"city transit",           RS_TOKEN,        RS_LOW,    false, true,  false, "Transit bus"},
  {"rail",         RS_TOKEN,        RS_LOW,    false, true,  false, "Commuter train"},
  {"kajeet",        RS_SUB,          RS_LOW,    false, true,  false, "School bus"},
  {"smartbus",      RS_SUB,          RS_LOW,    false, true,  false, "School bus"},
  {"greyhound",     RS_SUB,          RS_LOW,    false, true,  false, "Coach bus"},
  {"FORDPROEX",     RS_PREFIX,       RS_LOW,    false, false, false, "Ford Pro fleet"},

  // --- consumer hotspots on fleet-vendor hardware (Inseego MiFi / home
  // gateways): seen 2026-10-01 as "Verizon-M3100-XXXX", "FX3100-XXXX". ---
  {"Verizon-",      RS_PREFIX,       RS_LOW,    false, true,  true,  "Consumer hotspot"},
  {"FX3100",        RS_PREFIX,       RS_LOW,    false, true,  true,  "Home gateway"},
  {"FX2000",        RS_PREFIX,       RS_LOW,    false, true,  true,  "Home gateway"},
  {"MiFi",          RS_PREFIX,       RS_LOW,    false, true,  true,  "Consumer hotspot"},
  {"Jetpack",       RS_SUB,          RS_LOW,    false, true,  true,  "Consumer hotspot"},
  {"Inseego",       RS_PREFIX,       RS_LOW,    false, true,  true,  "Consumer hotspot"},

  // --- local agencies: only on a fleet/police-vendor router (Cradlepoint,
  // Sierra, ...). Add your own town / county abbreviations here. After the
  // transit rules on purpose: "City Transit" on a bus Cradlepoint is a bus,
  // not the city's squad car. ---
  {"TWN",           RS_TOKEN,        RS_POLICE, false, false, true,  "Agency router"},  // example: a town fleet tag
  {"village",       RS_SUB,          RS_POLICE, false, false, true,  "Agency router"},
  {"city",          RS_TOKEN,        RS_POLICE, false, false, true,  "Agency router"},
  {"county",        RS_SUB,          RS_POLICE, false, false, true,  "Agency router"},
  {"squad",         RS_SUB,          RS_POLICE, false, false, true,  "Squad router"},
  {"unit",          RS_TOKEN,        RS_POLICE, false, false, true,  "Squad router"},
  {"PSAP",          RS_TOKEN,        RS_POLICE, false, false, true,  "Agency router"},
};
static const int ROAD_SSID_RULE_COUNT = sizeof(road_ssid_rules) / sizeof(road_ssid_rules[0]);

static inline bool rsIsAlnum(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline const char* rsStrcasestr(const char* h, const char* n) {
  const size_t len = strlen(n);
  for (; *h; ++h) if (strncasecmp(h, n, len) == 0) return h;
  return len ? nullptr : h;
}

// Calls fn(token, len) for each run of alphanumerics; stops when fn returns true.
template <typename F>
static bool rsAnyToken(const char* s, F fn) {
  while (*s) {
    while (*s && !rsIsAlnum(*s)) s++;
    const char* t = s;
    while (*s && rsIsAlnum(*s)) s++;
    if (s > t && fn(t, (size_t)(s - t))) return true;
  }
  return false;
}

static inline bool rsAllUpper(const char* t, size_t n) {
  for (size_t i = 0; i < n; i++) if (t[i] < 'A' || t[i] > 'Z') return false;
  return true;
}

static inline bool rsRuleMatches(const RoadSsidRule& r, const char* ssid) {
  switch (r.how) {
    case RS_SUB:
      return rsStrcasestr(ssid, r.pat) != nullptr;
    case RS_PREFIX:
      return strncasecmp(ssid, r.pat, strlen(r.pat)) == 0;
    case RS_PREFIX_DIGIT: {
      const size_t n = strlen(r.pat);
      return strncasecmp(ssid, r.pat, n) == 0 && isdigit((unsigned char)ssid[n]);
    }
    case RS_TOKEN: {
      const size_t n = strlen(r.pat);
      return rsAnyToken(ssid, [&](const char* t, size_t len) {
        return len == n && strncasecmp(t, r.pat, n) == 0;
      });
    }
    case RS_AGENCY_PD:
      return rsAnyToken(ssid, [](const char* t, size_t len) {
        return len >= 3 && len <= 5 && rsAllUpper(t, len) &&
               t[len - 2] == 'P' && t[len - 1] == 'D';
      });
    case RS_AGENCY_SO:
      return rsAnyToken(ssid, [](const char* t, size_t len) {
        return len == 4 && rsAllUpper(t, len) && t[2] == 'S' && t[3] == 'O';
      });
    default:
      return false;
  }
}

// Index of the first rule matching this SSID (or BLE name), or -1.
//   ownName:  the text came from the device itself asking for / naming
//             something — a probe-request SSID or a BLE name — where only
//             rules with .probes apply.
//   fleetOui: the transmitter has a fleet/police vendor prefix, which
//             unlocks the local-agency rules.
// Joke home networks ("Police Surveillance Van", "Not The Police", "FBI
// Stakeout"): common, fixed, and never an agency's own name. These words
// switch the police rules off for that SSID (fleet / transit rules still apply).
static inline bool rsJokeSsid(const char* ssid) {
  static const char* const words[] = {"van", "not", "fbi", "cia", "nsa", "surveillance",
                                      "stakeout", "undercover", "spy", "definitely"};
  return rsAnyToken(ssid, [](const char* t, size_t len) {
    for (const char* w : words)
      if (strlen(w) == len && strncasecmp(t, w, len) == 0) return true;
    return false;
  });
}

static int rwRoadSsidRule(const char* ssid, bool ownName, bool fleetOui) {
  if (!ssid || !ssid[0]) return -1;
  for (int i = 0; i < ROAD_SSID_RULE_COUNT; i++) {
    const RoadSsidRule& r = road_ssid_rules[i];
    if (ownName && !r.probes) continue;
    if (r.fleetOui && !fleetOui) continue;
    if (!rsRuleMatches(r, ssid)) continue;
    if (r.cat == RS_POLICE && rsJokeSsid(ssid)) continue;   // only checked on a police match
    return i;
  }
  return -1;
}
