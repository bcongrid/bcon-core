#include "store.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef ARDUINO
#include <Arduino.h>
#endif
#ifdef _WIN32
#include <direct.h>
#elif !defined(FDB_USING_FAL_MODE)
#include <sys/stat.h>
#endif

extern "C" void bcon_fdb_print(const char* fmt, ...) {
  char b[160];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
#ifdef ARDUINO
  Serial.print(b);
#else
  fputs(b, stdout);
#endif
}

namespace bcon {

namespace {
fdb_time_t no_time() { return 0; }

// Bereich leeren. Dateimodus: die Sektordateien der Datenbank entfernen ("<name>.fdb.<n>", Name wie FlashDB auf
// 8 Zeichen gekuerzt), ohne Shell - geht am PC und im Dateisystem des Geraets.
bool erase_where(const char* where, const char* name, size_t size) {
#ifdef FDB_USING_FAL_MODE
  (void)name;
  (void)size;
  const fal_partition* p = fal_partition_find(where);
  return p && fal_partition_erase_all(p) >= 0;
#else
  char pfad[128];
  for (size_t i = 0; i * 4096 < size; ++i) {
    snprintf(pfad, sizeof pfad, "%s/%.8s.fdb.%u", where, name, static_cast<unsigned>(i));
    remove(pfad);
  }
  return true;
#endif
}

#ifndef FDB_USING_FAL_MODE
void ensure_dir(const char* where) {
#ifdef _WIN32
  _mkdir(where);
#else
  mkdir(where, 0755);
#endif
}
#endif

// Rueckruf-Huelle fuer FlashDB-Iterationen mit Lambda
template <typename F>
void ts_iter(fdb_tsdb_t db, uint32_t from, uint32_t to, bool reverse, F f) {
  struct Ctx {
    F* f;
  } c{&f};
  auto cb = [](fdb_tsl_t tsl, void* arg) -> bool { return (*static_cast<Ctx*>(arg)->f)(tsl); };
  if (reverse)
    fdb_tsl_iter_by_time(db, static_cast<fdb_time_t>(to), static_cast<fdb_time_t>(from), cb, &c);
  else
    fdb_tsl_iter_by_time(db, static_cast<fdb_time_t>(from), static_cast<fdb_time_t>(to), cb, &c);
}

size_t read_tsl(fdb_tsdb_t db, fdb_tsl_t tsl, void* buf, size_t cap) {
  size_t n = tsl->log_len < cap ? tsl->log_len : cap;
  struct fdb_blob b;
  return fdb_blob_read(reinterpret_cast<fdb_db_t>(db), fdb_tsl_to_blob(tsl, fdb_blob_make(&b, buf, n)));
}
}  // namespace

bool store_init() {
#ifdef FDB_USING_FAL_MODE
  static bool done = false;
  if (!done) done = fal_init() > 0;
  return done;
#else
  return true;
#endif
}

// ---------------------------------------------------------------- TopicLog

bool TopicLog::open(const char* name, const char* where, size_t max_blob, size_t pc_size) {
  if (open_) close();
  if (!store_init()) return false;
  snprintf(name_, sizeof name_, "%s", name);
  snprintf(where_, sizeof where_, "%s", where);
  max_blob_ = max_blob;
  pc_size_ = pc_size;
  db_ = {};
#ifndef FDB_USING_FAL_MODE
  ensure_dir(where);
  bool fm = true;
  uint32_t sec = 4096, max = static_cast<uint32_t>(pc_size);
  fdb_tsdb_control(&db_, FDB_TSDB_CTRL_SET_FILE_MODE, &fm);
  fdb_tsdb_control(&db_, FDB_TSDB_CTRL_SET_SEC_SIZE, &sec);
  fdb_tsdb_control(&db_, FDB_TSDB_CTRL_SET_MAX_SIZE, &max);
#endif
  if (fdb_tsdb_init(&db_, name_, where_, no_time, max_blob, nullptr) != FDB_NO_ERR) return false;
  fdb_time_t last = 0;
  fdb_tsdb_control(&db_, FDB_TSDB_CTRL_GET_LAST_TIME, &last);
  last_ = last > 0 ? static_cast<uint32_t>(last) : 0;
  open_ = true;
  return true;
}

void TopicLog::close() {
  if (open_) fdb_tsdb_deinit(&db_);
  open_ = false;
}

bool TopicLog::format() {
  close();
  erase_where(where_, name_, pc_size_);
  return open(name_, where_, max_blob_, pc_size_);
}

uint32_t TopicLog::first() const {
  uint32_t f = 0;
  ts_iter(const_cast<fdb_tsdb_t>(&db_), 1, 0x7fffffff, false, [&](fdb_tsl_t tsl) {
    if (tsl->status == FDB_TSL_PRE_WRITE) return false;
    f = static_cast<uint32_t>(tsl->time);
    return true;
  });
  return f;
}

bool TopicLog::append(const void* blob, size_t n, uint32_t* num) {
  uint32_t k = last_ + 1;
  if (!append_at(k, blob, n)) return false;
  if (num) *num = k;
  return true;
}

bool TopicLog::append_at(uint32_t num, const void* blob, size_t n) {
  if (!open_ || num <= last_ || n > max_blob_) return false;
  struct fdb_blob b;
  if (fdb_tsl_append_with_ts(&db_, fdb_blob_make(&b, blob, n), static_cast<fdb_time_t>(num)) != FDB_NO_ERR)
    return false;
  last_ = num;
  return true;
}

size_t TopicLog::read(uint32_t num, void* buf, size_t cap, bool* deleted, bool* marked) const {
  size_t got = 0;
  ts_iter(const_cast<fdb_tsdb_t>(&db_), num, num, false, [&](fdb_tsl_t tsl) {
    if (tsl->status == FDB_TSL_PRE_WRITE) return false;
    got = read_tsl(const_cast<fdb_tsdb_t>(&db_), tsl, buf, cap);
    if (deleted) *deleted = tsl->status == FDB_TSL_DELETED;
    if (marked) *marked = tsl->status == FDB_TSL_USER_STATUS1;
    return true;
  });
  return got;
}

static TopicLog::Stand stand_von(fdb_tsl_status_t st) {
  return st == FDB_TSL_DELETED ? TopicLog::kGeloescht : st == FDB_TSL_USER_STATUS1 ? TopicLog::kMarkiert : TopicLog::kNeu;
}

void TopicLog::each_stand(uint32_t from, uint32_t to, bool reverse, uint8_t* buf, size_t cap, CbStand cb,
                          void* arg) const {
  if (!open_) return;
  if (!from) from = 1;
  if (!to || to > last_) to = last_;
  if (from > to) return;
  ts_iter(const_cast<fdb_tsdb_t>(&db_), from, to, reverse, [&](fdb_tsl_t tsl) {
    if (tsl->status == FDB_TSL_PRE_WRITE) return false;  // halb geschrieben (Stromausfall)
    size_t n = read_tsl(const_cast<fdb_tsdb_t>(&db_), tsl, buf, cap);
    return cb(static_cast<uint32_t>(tsl->time), buf, n, stand_von(tsl->status), arg);
  });
}

void TopicLog::each(uint32_t from, uint32_t to, bool reverse, uint8_t* buf, size_t cap, Cb cb, void* arg) const {
  if (!open_) return;
  if (!from) from = 1;
  if (!to || to > last_) to = last_;
  if (from > to) return;
  ts_iter(const_cast<fdb_tsdb_t>(&db_), from, to, reverse, [&](fdb_tsl_t tsl) {
    if (tsl->status == FDB_TSL_PRE_WRITE) return false;  // halb geschrieben (Stromausfall)
    size_t n = read_tsl(const_cast<fdb_tsdb_t>(&db_), tsl, buf, cap);
    return cb(static_cast<uint32_t>(tsl->time), buf, n, tsl->status == FDB_TSL_DELETED, arg);
  });
}

size_t TopicLog::count(uint32_t from, uint32_t to) const {
  if (!open_) return 0;
  if (!from) from = 1;
  if (!to || to > last_) to = last_;
  if (from > to) return 0;
  fdb_tsdb_t db = const_cast<fdb_tsdb_t>(&db_);
  return fdb_tsl_query_count(db, static_cast<fdb_time_t>(from), static_cast<fdb_time_t>(to), FDB_TSL_WRITE) +
         fdb_tsl_query_count(db, static_cast<fdb_time_t>(from), static_cast<fdb_time_t>(to), FDB_TSL_USER_STATUS1);
}

bool TopicLog::mark_deleted(uint32_t num) {
  bool ok = false;
  ts_iter(&db_, num, num, false, [&](fdb_tsl_t tsl) {
    if (tsl->status == FDB_TSL_WRITE || tsl->status == FDB_TSL_USER_STATUS1)
      ok = fdb_tsl_set_status(&db_, tsl, FDB_TSL_DELETED) == FDB_NO_ERR;
    return true;
  });
  return ok;
}

bool TopicLog::mark(uint32_t num) {
  bool ok = false;
  ts_iter(&db_, num, num, false, [&](fdb_tsl_t tsl) {
    if (tsl->status == FDB_TSL_WRITE) ok = fdb_tsl_set_status(&db_, tsl, FDB_TSL_USER_STATUS1) == FDB_NO_ERR;
    return true;
  });
  return ok;
}

Usage TopicLog::usage() const {
  Usage u;
  if (!open_) return u;
  uint32_t sec = db_.parent.sec_size, max = db_.parent.max_size;
  if (!sec || !max) return u;
  u.total = max;
  uint32_t span = (db_.cur_sec.addr + max - db_.parent.oldest_addr) % max;
  uint32_t cur = db_.cur_sec.remain < sec ? sec - static_cast<uint32_t>(db_.cur_sec.remain) : 0;
  u.used = span + cur;
  u.wrapped = db_.parent.oldest_addr != 0;
  return u;
}

size_t TopicLog::capacity() const { return open_ ? fdb_tsl_max_blob_count(const_cast<fdb_tsdb_t>(&db_)) : 0; }

// ---------------------------------------------------------------- Kv

bool Kv::open(const char* name, const char* where, size_t pc_size) {
  if (open_) close();
  if (!store_init()) return false;
  snprintf(name_, sizeof name_, "%s", name);
  snprintf(where_, sizeof where_, "%s", where);
  pc_size_ = pc_size;
  db_ = {};
#ifndef FDB_USING_FAL_MODE
  ensure_dir(where);
  bool fm = true;
  uint32_t sec = 4096, max = static_cast<uint32_t>(pc_size);
  fdb_kvdb_control(&db_, FDB_KVDB_CTRL_SET_FILE_MODE, &fm);
  fdb_kvdb_control(&db_, FDB_KVDB_CTRL_SET_SEC_SIZE, &sec);
  fdb_kvdb_control(&db_, FDB_KVDB_CTRL_SET_MAX_SIZE, &max);
#endif
  if (fdb_kvdb_init(&db_, name_, where_, nullptr, nullptr) != FDB_NO_ERR) return false;
  open_ = true;
  return true;
}

void Kv::close() {
  if (open_) fdb_kvdb_deinit(&db_);
  open_ = false;
}

bool Kv::format() {
  close();
  erase_where(where_, name_, pc_size_);
  return open(name_, where_, pc_size_);
}

size_t Kv::get(const char* key, void* buf, size_t cap) const {
  if (!open_) return 0;
  struct fdb_blob b;
  return fdb_kv_get_blob(const_cast<fdb_kvdb_t>(&db_), key, fdb_blob_make(&b, buf, cap));
}

bool Kv::set(const char* key, const void* v, size_t n) {
  if (!open_) return false;
  if (!n) return del(key);
  struct fdb_blob b;
  return fdb_kv_set_blob(&db_, key, fdb_blob_make(&b, v, n)) == FDB_NO_ERR;
}

bool Kv::del(const char* key) { return open_ && fdb_kv_del(&db_, key) == FDB_NO_ERR; }

Usage Kv::usage() const {
  Usage u;
  if (!open_) return u;
  fdb_kvdb_t db = const_cast<fdb_kvdb_t>(&db_);
  uint32_t sec = db->parent.sec_size, max = db->parent.max_size;
  u.total = max > sec ? max - sec : max;
  struct fdb_kv_iterator itr;
  fdb_kv_iterator_init(db, &itr);
  while (fdb_kv_iterate(db, &itr)) u.used += itr.curr_kv.len;
  return u;
}

void Kv::each(const char* prefix, uint8_t* buf, size_t cap, Cb cb, void* arg) const {
  if (!open_) return;
  size_t pl = prefix ? strlen(prefix) : 0;
  struct fdb_kv_iterator itr;
  fdb_kvdb_t db = const_cast<fdb_kvdb_t>(&db_);
  fdb_kv_iterator_init(db, &itr);
  while (fdb_kv_iterate(db, &itr)) {
    if (pl && strncmp(itr.curr_kv.name, prefix, pl)) continue;
    size_t n = 0;
    if (cap) {
      struct fdb_blob b;
      size_t want = itr.curr_kv.value_len < cap ? itr.curr_kv.value_len : cap;
      n = fdb_blob_read(reinterpret_cast<fdb_db_t>(db), fdb_kv_to_blob(&itr.curr_kv, fdb_blob_make(&b, buf, want)));
    }
    if (cb(itr.curr_kv.name, buf, n, itr.curr_kv.value_len, arg)) return;
  }
}

// ---------------------------------------------------------------- FpTable

FpTable::~FpTable() { free(e_); }

bool FpTable::begin(size_t cap) {
  if (e_ && cap_ == cap) {
    clear();
    return true;
  }
  free(e_);
  e_ = static_cast<E*>(calloc(cap, sizeof(E)));
  cap_ = e_ ? cap : 0;
  n_ = head_ = 0;
  return e_ != nullptr;
}

void FpTable::add(uint32_t hash, uint32_t ref) {
  if (!cap_) return;
  e_[head_] = {hash, ref};
  head_ = (head_ + 1) % cap_;
  if (n_ < cap_) ++n_;
}

bool FpTable::find(uint32_t hash, Cb cb, void* arg) const {
  for (size_t k = 0; k < n_; ++k) {
    size_t i = (head_ + cap_ - 1 - k) % cap_;  // neueste zuerst
    if (e_[i].h == hash && cb(e_[i].ref, arg)) return true;
  }
  return false;
}

uint32_t FpTable::hash8(const uint8_t* id) {
  uint32_t h = static_cast<uint32_t>(id[0]) | id[1] << 8 | id[2] << 16 | static_cast<uint32_t>(id[3]) << 24;
  return h ^ (static_cast<uint32_t>(id[4]) << 7) | 1;  // nie 0
}

}  // namespace bcon
