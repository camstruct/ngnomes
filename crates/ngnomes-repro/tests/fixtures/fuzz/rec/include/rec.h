#ifndef REC_H
#define REC_H
#include <stddef.h>
/* Parses one record; returns its first payload byte, or -1. */
int rec_parse(const unsigned char *buf, size_t n);
/* The same for a record of the legacy format. */
int rec_legacy_parse(const unsigned char *buf, size_t n);
/* What no record reaches. */
int rec_unused(int x);
#endif
