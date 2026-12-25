/* Exact ChicagoHS finger-detection framing and base arithmetic, no hardware. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "frame.h"
#include "chicago_fdt.h"

static void event_frame(unsigned char *p, unsigned int status, unsigned int zone)
{
	unsigned char sum = 0;
	memset(p, 0, CHICAGO_FDT_EVENT_SIZE);
	p[0] = 0xa0; p[1] = 20; p[3] = 0xb4; p[4] = 0x32; p[5] = 17;
	p[7] = status; p[8] = status >> 8; p[9] = 0x3f;
	for (unsigned int i = 0; i < 12; i += 2) { p[11 + i] = zone; p[12 + i] = zone >> 8; }
	for (unsigned int i = 4; i < 23; i++) sum += p[i];
	p[23] = 0xaa - sum;
}

int main(void)
{
	unsigned char base[12] = {0}, p[24], old[12];
	assert(chicago_fdt_request(p, sizeof(p), CHICAGO_FDT_MANUAL, base) == 22);
	assert(frame_valid(p, 22) && p[4] == 0x36 && p[5] == 15 && p[7] == 0x0d && p[8] == 1);
	assert(!chicago_fdt_request(p, 21, CHICAGO_FDT_DOWN, base));
	assert(!chicago_fdt_request(p, sizeof(p), 0xf0, base));
	event_frame(p, 0x100, 0x0146);
	assert(frame_valid(p, 24) && chicago_fdt_is_event(p, 24) && !chicago_fdt_is_event(p, 23));
	assert(chicago_fdt_event(p) == CHICAGO_FDT_BASE && chicago_fdt_down_base(p, base));
	for (unsigned int i = 0; i < 12; i += 2) assert(base[i] == 0x80 && base[i + 1] == 0xa3);
	assert(chicago_fdt_request(p, sizeof(p), CHICAGO_FDT_DOWN, base) == 22);
	assert(frame_valid(p, 22) && p[4] == 0x32 && p[7] == 0x0c && !memcmp(p + 9, base, 12));
	memcpy(old, base, 12);
	event_frame(p, 0x100, 0); assert(!chicago_fdt_down_base(p, base) && !memcmp(old, base, 12));
	event_frame(p, 0x100, 0x1ff); assert(!chicago_fdt_down_base(p, base) && !memcmp(old, base, 12));
	event_frame(p, 2, 1); assert(chicago_fdt_event(p) == CHICAGO_FDT_FINGER);
	event_frame(p, 0x82, 1); assert(chicago_fdt_event(p) == CHICAGO_FDT_REVERSE);
	event_frame(p, 0x400, 1); assert(chicago_fdt_event(p) == CHICAGO_FDT_NONE);
	event_frame(p, 0x800, 1); assert(chicago_fdt_event(p) == CHICAGO_FDT_FAULT);
	event_frame(p, 0x1234, 1); assert(chicago_fdt_event(p) == CHICAGO_FDT_FAULT);
	puts("Chicago finger-detection framing, events and base bounds passed");
}
