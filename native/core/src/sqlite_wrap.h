// Minimal dynamic SQLite loader: winsqlite3.dll on Windows (ships with
// the OS), libsqlite3.so.0 elsewhere. No SDK headers, no import lib,
// no vendored amalgamation — the DB file format is what matters, and
// it is identical to the Python app's hashes.db.
#pragma once
#include <cstdint>
#include <string>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX  // keep windows.h min/max macros out of std::
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace sc_sqlite {

struct Db;
struct Stmt;
using OpenFn = int (*)(const char*, Db**);
using CloseFn = int (*)(Db*);
using PrepareFn = int (*)(Db*, const char*, int, Stmt**, const char**);
using BindTextFn = int (*)(Stmt*, int, const char*, int, void (*)(void*));
using BindInt64Fn = int (*)(Stmt*, int, long long);
using StepFn = int (*)(Stmt*);
using ColumnTextFn = const unsigned char* (*)(Stmt*, int);
using ColumnInt64Fn = long long (*)(Stmt*, int);
using FinalizeFn = int (*)(Stmt*);
using ExecFn = int (*)(Db*, const char*, void*, void*, char**);

struct Api {
    OpenFn open = nullptr; CloseFn close = nullptr; PrepareFn prepare = nullptr;
    BindTextFn bind_text = nullptr; BindInt64Fn bind_int64 = nullptr;
    StepFn step = nullptr; ColumnTextFn column_text = nullptr;
    ColumnInt64Fn column_int64 = nullptr; FinalizeFn finalize = nullptr;
    ExecFn exec = nullptr;
    bool ok = false;
};

inline const Api& api() {
    static Api a = [] {
        Api api;
#if defined(_WIN32)
        HMODULE h = LoadLibraryW(L"winsqlite3.dll");
        if (!h) return api;
        auto sym = [&](const char* n) { return reinterpret_cast<void*>(GetProcAddress(h, n)); };
#else
        void* h = dlopen("libsqlite3.so.0", RTLD_NOW);
        if (!h) h = dlopen("libsqlite3.so", RTLD_NOW);
        if (!h) return api;
        auto sym = [&](const char* n) { return dlsym(h, n); };
#endif
        api.open = reinterpret_cast<OpenFn>(sym("sqlite3_open"));
        api.close = reinterpret_cast<CloseFn>(sym("sqlite3_close"));
        api.prepare = reinterpret_cast<PrepareFn>(sym("sqlite3_prepare_v2"));
        api.bind_text = reinterpret_cast<BindTextFn>(sym("sqlite3_bind_text"));
        api.bind_int64 = reinterpret_cast<BindInt64Fn>(sym("sqlite3_bind_int64"));
        api.step = reinterpret_cast<StepFn>(sym("sqlite3_step"));
        api.column_text = reinterpret_cast<ColumnTextFn>(sym("sqlite3_column_text"));
        api.column_int64 = reinterpret_cast<ColumnInt64Fn>(sym("sqlite3_column_int64"));
        api.finalize = reinterpret_cast<FinalizeFn>(sym("sqlite3_finalize"));
        api.exec = reinterpret_cast<ExecFn>(sym("sqlite3_exec"));
        api.ok = api.open && api.close && api.prepare && api.bind_text &&
                 api.step && api.column_text && api.finalize && api.exec;
        return api;
    }();
    return a;
}

inline const int ROW = 100, DONE = 101;
// SQLITE_TRANSIENT = (void(*)(void*))-1
inline void (*transient())(void*) {
    return reinterpret_cast<void (*)(void*)>(static_cast<intptr_t>(-1));
}

struct Connection {
    Db* db = nullptr;
    explicit Connection(const std::string& path) {
        if (api().ok && api().open(path.c_str(), &db) != 0) { close(); }
        if (db) {
            api().exec(db,
                "CREATE TABLE IF NOT EXISTS hashes(hash TEXT PRIMARY KEY, name TEXT,"
                " source TEXT, first_seen INTEGER, last_seen INTEGER);"
                "CREATE TABLE IF NOT EXISTS feed_runs(id INTEGER PRIMARY KEY"
                " AUTOINCREMENT, source TEXT, fetched INTEGER, added INTEGER,"
                " total INTEGER, note TEXT);",
                nullptr, nullptr, nullptr);
        }
    }
    ~Connection() { close(); }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    bool ok() const { return db != nullptr; }
    void close() { if (db) { api().close(db); db = nullptr; } }
};

struct Statement {
    Stmt* stmt = nullptr;
    Statement(Connection& c, const char* sql) {
        if (c.ok()) api().prepare(c.db, sql, -1, &stmt, nullptr);
    }
    ~Statement() { if (stmt) api().finalize(stmt); }
    bool ok() const { return stmt != nullptr; }
    void bind(int i, const std::string& v) {
        api().bind_text(stmt, i, v.c_str(), static_cast<int>(v.size()), transient());
    }
    void bind(int i, long long v) { api().bind_int64(stmt, i, v); }
    bool step_row() { return api().step(stmt) == ROW; }
    int step() { return api().step(stmt); }
    std::string text(int col) {
        const unsigned char* t = api().column_text(stmt, col);
        return t ? reinterpret_cast<const char*>(t) : "";
    }
    long long integer(int col) { return api().column_int64(stmt, col); }
};

}  // namespace sc_sqlite
