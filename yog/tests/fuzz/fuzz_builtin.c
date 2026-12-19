/*
 * fuzz_builtin.c -- libFuzzer harness for the text built-ins.
 *
 * The compile harness (fuzz_compile.c) exercises policies and JSON requests.
 * This target drives the safety-critical string primitives directly, because a
 * bug here would decide the wrong way even with a correct policy:
 *
 *   matches, glob, under, starts_with, ends_with, contains, cidr, in
 *
 * The first byte selects the built-in; the remaining bytes are split into
 * arguments.  Lengths are capped a little above the documented limits so the
 * over-limit rejection paths are reached too.  A return of false is an
 * evaluation error, which every caller treats as DENY; the harness only
 * requires that the call terminates without a crash, hang, leak or sanitizer
 * finding.
 *
 * Build (Clang):
 *   clang -std=c11 -g -O1 -fsanitize=fuzzer,address,undefined \
 *         -I yog/src yog/tests/fuzz/fuzz_builtin.c yog/src/builtin/builtin.c \
 *         -o fuzz_builtin
 *   ./fuzz_builtin yog/tests/fuzz/seeds/builtin -max_total_time=60
 *
 * CMake builds this as the `fuzz_builtin` target with -DYOG_FUZZ=ON.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "builtin/builtin.h"

#define TEXT_CAP (YOG_BUILTIN_MAX_TEXT + 64u)
#define PATTERN_CAP (YOG_BUILTIN_MAX_PATTERN + 64u)

static size_t capped(size_t value, size_t limit)
{
    return value > limit ? limit : value;
}

static void text_arg(YogBuiltinArg *arg, const uint8_t *data, size_t length, size_t limit)
{
    arg->kind = YOG_ARG_TEXT;
    arg->text = (const char *)data;
    arg->length = capped(length, limit);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const YogBuiltinId ids[] = {
        YOG_BUILTIN_IN,      YOG_BUILTIN_MATCHES,    YOG_BUILTIN_GLOB,     YOG_BUILTIN_UNDER,
        YOG_BUILTIN_STARTS_WITH, YOG_BUILTIN_ENDS_WITH, YOG_BUILTIN_CONTAINS, YOG_BUILTIN_CIDR,
    };
    YogBuiltinArg args[4];
    YogBuiltinId id;
    bool result = false;
    char message[192];
    unsigned selector;
    size_t count, i, split, step;

    if (size < 3u) return 0;

    selector = (unsigned)(data[0] % (uint8_t)(sizeof(ids) / sizeof(ids[0])));
    id = ids[selector];
    data += 1;
    size -= 1;

    memset(args, 0, sizeof(args));
    memset(message, 0, sizeof(message));

    if (id == YOG_BUILTIN_IN) {
        count = 2u + (size_t)(data[0] % 3u);       /* 2..4 arguments */
        data += 1;
        size -= 1;
        if (size < count) return 0;
        step = size / count;
        for (i = 0; i < count; ++i) {
            size_t offset = i * step;
            size_t length = (i + 1u == count) ? size - offset : step;
            text_arg(&args[i], data + offset, length, TEXT_CAP);
        }
    } else {
        split = size / 2u;
        text_arg(&args[0], data, split, TEXT_CAP);
        text_arg(&args[1], data + split, size - split,
                 (id == YOG_BUILTIN_MATCHES || id == YOG_BUILTIN_GLOB) ? PATTERN_CAP : TEXT_CAP);
        count = 2u;

        /* A high bit in the selector byte occasionally supplies the wrong
         * argument kind, so type rejection is fuzzed as well as content. */
        if ((data[0] & 0x80u) != 0u) {
            args[0].kind = YOG_ARG_INTEGER;
            args[0].integer = (int64_t)(data[0] & 0x7fu);
        }
    }

    (void)yog_builtin_eval(id, args, count, &result, message, sizeof(message));
    (void)yog_builtin_find((const char *)data, capped(size, 32u), count);
    (void)yog_builtin_name(id);
    return 0;
}
