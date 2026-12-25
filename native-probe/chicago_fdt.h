/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef GXFP_CHICAGO_FDT_H
#define GXFP_CHICAGO_FDT_H

/* ChicagoHS finger detection (FDT), from this model's original gfspi.dll
 * 1.1.151.18: ChicagoHUSetMode(3, n) 0x18002d190, chicagoHUget_fdtdata
 * 0x1800307c0, gfCheckFDTBase 0x180030e8c and gfFDTDownbase 0x180030fa8.
 * Category 3 only selects a volatile scan mode. Six zones, 16 bits each.
 */
#define CHICAGO_FDT_BASE_SIZE 12U
#define CHICAGO_FDT_REQUEST_SIZE 22U
#define CHICAGO_FDT_EVENT_SIZE 24U
#define CHICAGO_FDT_DOWN 0x32
#define CHICAGO_FDT_MANUAL 0x36

enum chicago_fdt_event {
	CHICAGO_FDT_NONE,	/* idle timeout, temperature, data or ESD notice */
	CHICAGO_FDT_FINGER,	/* a finger arrived in down mode */
	CHICAGO_FDT_BASE,	/* manual measurement: a new base is available */
	CHICAGO_FDT_REVERSE,	/* signal fell below the base: arm again with it */
	CHICAGO_FDT_FAULT,	/* reset or unknown state */
};

static inline unsigned int chicago_fdt_request(unsigned char *p, unsigned int capacity,
		unsigned char command, const unsigned char *base)
{
	unsigned int i;
	unsigned char sum = 0;
	if (capacity < CHICAGO_FDT_REQUEST_SIZE ||
	    (command != CHICAGO_FDT_DOWN && command != CHICAGO_FDT_MANUAL))
		return 0;
	p[0] = 0xa0; p[1] = CHICAGO_FDT_REQUEST_SIZE - 4; p[2] = 0;
	p[3] = (unsigned char)(p[0] + p[1]);
	p[4] = command; p[5] = CHICAGO_FDT_BASE_SIZE + 3; p[6] = 0;
	p[7] = command == CHICAGO_FDT_DOWN ? 0x0c : 0x0d;
	p[8] = 1; /* A base follows. */
	for (i = 0; i < CHICAGO_FDT_BASE_SIZE; i++) p[9 + i] = base[i];
	for (i = 4; i < CHICAGO_FDT_REQUEST_SIZE - 1; i++) sum += p[i];
	p[CHICAGO_FDT_REQUEST_SIZE - 1] = (unsigned char)(0xaa - sum);
	return CHICAGO_FDT_REQUEST_SIZE;
}

/* The caller has already checked the frame's length fields and checksum. */
static inline int chicago_fdt_is_event(const unsigned char *p, unsigned int n)
{
	return n == CHICAGO_FDT_EVENT_SIZE && (p[4] & 0xf0) == 0x30;
}

static inline enum chicago_fdt_event chicago_fdt_event(const unsigned char *p)
{
	switch (p[7] | ((unsigned int)p[8] << 8)) {
	case 0x0002: return CHICAGO_FDT_FINGER;
	case 0x0080: case 0x0082: return CHICAGO_FDT_REVERSE;
	case 0x0100: return CHICAGO_FDT_BASE;
	case 0x0001: case 0x0004: case 0x0008: case 0x0010:
	case 0x0020: case 0x0040: case 0x0400: return CHICAGO_FDT_NONE;
	}
	return CHICAGO_FDT_FAULT;
}

/* gfFDTDownbase; an invalid measurement leaves the previous base in place. */
static inline int chicago_fdt_down_base(const unsigned char *event, unsigned char *base)
{
	const unsigned char *data = event + 11;
	unsigned char next[CHICAGO_FDT_BASE_SIZE];
	unsigned int i, value;
	for (i = 0; i < CHICAGO_FDT_BASE_SIZE; i += 2) {
		value = ((data[i] | ((unsigned int)data[i + 1] << 8)) >> 1) & 0xff;
		if (!value || value == 0xff) return 0;
		next[i] = 0x80;
		next[i + 1] = (unsigned char)value;
	}
	for (i = 0; i < CHICAGO_FDT_BASE_SIZE; i++) base[i] = next[i];
	return 1;
}
#endif
