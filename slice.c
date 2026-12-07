#include <assert.h>
#include <math.h>
#include <stdlib.h>

#include "slice.h"

struct Slice slice_construct(const char* data, const uint64_t length)
{
    assert(data != NULL || length == 0);
    assert(length <= PTRDIFF_MAX); /* catches a negative size passed by mistake */

    return (struct Slice){
        .data = data,
        .length = length
    };
}

struct Slice slice_drop(const struct Slice slice, const uint64_t index)
{
    assert(slice.data != NULL || slice.length == 0);
    assert(index <= slice.length);

    const uint64_t new_length = slice.length - index;
    return (struct Slice) {
        .data = &slice.data[index],
        .length = new_length
    };
}

struct Slice slice_take(const struct Slice slice, const uint64_t count)
{
    assert(count <= slice.length);

    return slice_construct(slice.data, count);
}

struct Slice slice_subslice(const struct Slice slice, const uint64_t start, const uint64_t end)
{
    assert(start <= end);

    return slice_substr(slice, start, end - start);
}

struct Slice slice_substr(const struct Slice slice, const uint64_t start, const uint64_t length)
{
    return slice_take(slice_drop(slice, start), length);
}

bool slice_equal(const struct Slice a, const struct Slice b)
{
    return a.length == b.length
        && (a.length == 0 || memcmp(a.data, b.data, a.length) == 0);
}

bool slice_equal_cstr(const struct Slice a, const char b[])
{
    return slice_equal(a, slice_construct0(b));
}

static int compare_lengths(const uint64_t a, const uint64_t b)
{
    if (a == b) {
        return 0;
    }
    return a < b ? -1 : 1;
}

int slice_compare(const struct Slice a, const struct Slice b)
{
    const uint64_t shared_length = a.length < b.length ? a.length : b.length;
    if (shared_length > 0) {
        const int order = memcmp(a.data, b.data, shared_length);
        if (order != 0) {
            return order;
        }
    }

    return compare_lengths(a.length, b.length);
}

int slice_compare_cstr(const struct Slice a, const char b[])
{
    return slice_compare(a, slice_construct0(b));
}

bool slice_starts_with(const struct Slice slice, const struct Slice prefix)
{
    return slice.length >= prefix.length
        && slice_equal(slice_take(slice, prefix.length), prefix);
}

bool slice_starts_with_cstr(const struct Slice slice, const char prefix[])
{
    return slice_starts_with(slice, slice_construct0(prefix));
}

bool slice_ends_with(const struct Slice slice, const struct Slice suffix)
{
    return slice.length >= suffix.length
        && slice_equal(slice_drop(slice, slice.length - suffix.length), suffix);
}

bool slice_ends_with_cstr(const struct Slice slice, const char suffix[])
{
    return slice_ends_with(slice, slice_construct0(suffix));
}

static struct OptionSlice match_at(const struct Slice haystack, const struct OptionU64 index, const uint64_t length)
{
    if (!index.some) {
        return option_slice_none();
    }

    return option_slice_some(slice_substr(haystack, index.value, length));
}

struct OptionSlice slice_find(const struct Slice haystack, const struct Slice needle)
{
    return match_at(haystack, slice_index_of(haystack, needle), needle.length);
}

struct OptionSlice slice_find_cstr(const struct Slice haystack, const char needle[])
{
    return slice_find(haystack, slice_construct0(needle));
}

struct OptionU64 slice_index_of(const struct Slice haystack, const struct Slice needle)
{
    if (needle.length == 0) {
        return option_u64_some(0);
    }

    /* Also keeps a NULL haystack (empty slice) away from memchr. */
    if (needle.length > haystack.length) {
        return option_u64_none();
    }

    /* Jump between occurrences of the needle's first byte, comparing at each. */
    const uint64_t last_start = haystack.length - needle.length;
    uint64_t start = 0;
    while (start <= last_start) {
        const char* candidate = memchr(&haystack.data[start], needle.data[0], last_start - start + 1);
        if (candidate == NULL) {
            return option_u64_none();
        }

        start = (uint64_t)(candidate - haystack.data);
        if (memcmp(candidate, needle.data, needle.length) == 0) {
            return option_u64_some(start);
        }
        start++;
    }

    return option_u64_none();
}

struct OptionU64 slice_index_of_cstr(const struct Slice haystack, const char needle[])
{
    return slice_index_of(haystack, slice_construct0(needle));
}

bool slice_contains(const struct Slice haystack, const struct Slice needle)
{
    return slice_index_of(haystack, needle).some;
}

bool slice_contains_cstr(const struct Slice haystack, const char needle[])
{
    return slice_index_of_cstr(haystack, needle).some;
}

static char ascii_lower(const char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool equal_ignore_case(const char* a, const char* b, const uint64_t length)
{
    for (uint64_t i = 0; i < length; i++) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }

    return true;
}

struct OptionU64 slice_index_of_ignore_case(const struct Slice haystack, const struct Slice needle)
{
    if (needle.length == 0) {
        return option_u64_some(0);
    }

    if (needle.length > haystack.length) {
        return option_u64_none();
    }

    const uint64_t last_start = haystack.length - needle.length;
    for (uint64_t start = 0; start <= last_start; start++) {
        if (equal_ignore_case(&haystack.data[start], needle.data, needle.length)) {
            return option_u64_some(start);
        }
    }

    return option_u64_none();
}

struct OptionU64 slice_index_of_ignore_case_cstr(const struct Slice haystack, const char needle[])
{
    return slice_index_of_ignore_case(haystack, slice_construct0(needle));
}

struct OptionSlice slice_find_ignore_case(const struct Slice haystack, const struct Slice needle)
{
    return match_at(haystack, slice_index_of_ignore_case(haystack, needle), needle.length);
}

struct OptionSlice slice_find_ignore_case_cstr(const struct Slice haystack, const char needle[])
{
    return slice_find_ignore_case(haystack, slice_construct0(needle));
}

bool slice_contains_ignore_case(const struct Slice haystack, const struct Slice needle)
{
    return slice_index_of_ignore_case(haystack, needle).some;
}

bool slice_contains_ignore_case_cstr(const struct Slice haystack, const char needle[])
{
    return slice_index_of_ignore_case_cstr(haystack, needle).some;
}

bool slice_equal_ignore_case(const struct Slice a, const struct Slice b)
{
    return a.length == b.length && equal_ignore_case(a.data, b.data, a.length);
}

bool slice_equal_ignore_case_cstr(const struct Slice a, const char b[])
{
    return slice_equal_ignore_case(a, slice_construct0(b));
}

int slice_compare_ignore_case(const struct Slice a, const struct Slice b)
{
    const uint64_t shared_length = a.length < b.length ? a.length : b.length;
    for (uint64_t i = 0; i < shared_length; i++) {
        const unsigned char lower_a = (unsigned char)ascii_lower(a.data[i]);
        const unsigned char lower_b = (unsigned char)ascii_lower(b.data[i]);
        if (lower_a != lower_b) {
            return lower_a < lower_b ? -1 : 1;
        }
    }

    return compare_lengths(a.length, b.length);
}

int slice_compare_ignore_case_cstr(const struct Slice a, const char b[])
{
    return slice_compare_ignore_case(a, slice_construct0(b));
}

bool slice_starts_with_ignore_case(const struct Slice slice, const struct Slice prefix)
{
    return slice.length >= prefix.length
        && slice_equal_ignore_case(slice_take(slice, prefix.length), prefix);
}

bool slice_starts_with_ignore_case_cstr(const struct Slice slice, const char prefix[])
{
    return slice_starts_with_ignore_case(slice, slice_construct0(prefix));
}

bool slice_ends_with_ignore_case(const struct Slice slice, const struct Slice suffix)
{
    return slice.length >= suffix.length
        && slice_equal_ignore_case(slice_drop(slice, slice.length - suffix.length), suffix);
}

bool slice_ends_with_ignore_case_cstr(const struct Slice slice, const char suffix[])
{
    return slice_ends_with_ignore_case(slice, slice_construct0(suffix));
}

static struct OptionU64 last_index_of(const struct Slice haystack, const struct Slice needle)
{
    assert(needle.length > 0);

    if (needle.length > haystack.length) {
        return option_u64_none();
    }

    for (uint64_t i = haystack.length - needle.length + 1; i > 0; i--) {
        if (memcmp(&haystack.data[i - 1], needle.data, needle.length) == 0) {
            return option_u64_some(i - 1);
        }
    }

    return option_u64_none();
}

static struct SliceSplit split_construct(
    const struct Slice slice,
    const struct Slice delimiter,
    const uint64_t n,
    const bool reverse,
    const bool remove_empty)
{
    assert(delimiter.length > 0);

    return (struct SliceSplit) {
        .remaining = slice,
        .delimiter = delimiter,
        .pieces_left = n,
        .reverse = reverse,
        .remove_empty = remove_empty
    };
}

struct SliceSplit slice_split(const struct Slice slice, const struct Slice delimiter)
{
    return split_construct(slice, delimiter, UINT64_MAX, false, false);
}

struct SliceSplit slice_split_cstr(const struct Slice slice, const char delimiter[])
{
    return slice_split(slice, slice_construct0(delimiter));
}

struct SliceSplit slice_rsplit(const struct Slice slice, const struct Slice delimiter)
{
    return split_construct(slice, delimiter, UINT64_MAX, true, false);
}

struct SliceSplit slice_rsplit_cstr(const struct Slice slice, const char delimiter[])
{
    return slice_rsplit(slice, slice_construct0(delimiter));
}

struct SliceSplit slice_splitn(const struct Slice slice, const struct Slice delimiter, const uint64_t n)
{
    return split_construct(slice, delimiter, n, false, false);
}

struct SliceSplit slice_splitn_cstr(const struct Slice slice, const char delimiter[], const uint64_t n)
{
    return slice_splitn(slice, slice_construct0(delimiter), n);
}

struct SliceSplit slice_rsplitn(const struct Slice slice, const struct Slice delimiter, const uint64_t n)
{
    return split_construct(slice, delimiter, n, true, false);
}

struct SliceSplit slice_rsplitn_cstr(const struct Slice slice, const char delimiter[], const uint64_t n)
{
    return slice_rsplitn(slice, slice_construct0(delimiter), n);
}

struct SliceSplit slice_split_remove_empty(const struct Slice slice, const struct Slice delimiter)
{
    return split_construct(slice, delimiter, UINT64_MAX, false, true);
}

struct SliceSplit slice_split_remove_empty_cstr(const struct Slice slice, const char delimiter[])
{
    return slice_split_remove_empty(slice, slice_construct0(delimiter));
}

struct SliceSplit slice_rsplit_remove_empty(const struct Slice slice, const struct Slice delimiter)
{
    return split_construct(slice, delimiter, UINT64_MAX, true, true);
}

struct SliceSplit slice_rsplit_remove_empty_cstr(const struct Slice slice, const char delimiter[])
{
    return slice_rsplit_remove_empty(slice, slice_construct0(delimiter));
}

struct SliceSplit slice_splitn_remove_empty(const struct Slice slice, const struct Slice delimiter, const uint64_t n)
{
    return split_construct(slice, delimiter, n, false, true);
}

struct SliceSplit slice_splitn_remove_empty_cstr(const struct Slice slice, const char delimiter[], const uint64_t n)
{
    return slice_splitn_remove_empty(slice, slice_construct0(delimiter), n);
}

struct SliceSplit slice_rsplitn_remove_empty(const struct Slice slice, const struct Slice delimiter, const uint64_t n)
{
    return split_construct(slice, delimiter, n, true, true);
}

struct SliceSplit slice_rsplitn_remove_empty_cstr(const struct Slice slice, const char delimiter[], const uint64_t n)
{
    return slice_rsplitn_remove_empty(slice, slice_construct0(delimiter), n);
}

static struct Slice drop_last(const struct Slice slice, const uint64_t count)
{
    assert(count <= slice.length);

    return slice_take(slice, slice.length - count);
}

static void split_skip_delimiters(struct SliceSplit* split)
{
    const struct Slice delimiter = split->delimiter;
    struct Slice remaining = split->remaining;

    if (split->reverse) {
        while (slice_ends_with(remaining, delimiter)) {
            remaining = drop_last(remaining, delimiter.length);
        }
    } else {
        while (slice_starts_with(remaining, delimiter)) {
            remaining = slice_drop(remaining, delimiter.length);
        }
    }

    split->remaining = remaining;
}

struct OptionSlice slice_split_next(struct SliceSplit* split)
{
    assert(split != NULL);

    if (split->pieces_left == 0) {
        return option_slice_none();
    }

    if (split->remove_empty) {
        split_skip_delimiters(split);
        if (split->remaining.length == 0) {
            split->pieces_left = 0;
            return option_slice_none();
        }
    }

    split->pieces_left--;
    if (split->pieces_left == 0) {
        return option_slice_some(split->remaining);
    }

    const struct OptionU64 index = split->reverse
        ? last_index_of(split->remaining, split->delimiter)
        : slice_index_of(split->remaining, split->delimiter);
    if (!index.some) {
        split->pieces_left = 0;
        return option_slice_some(split->remaining);
    }

    const struct Slice before = slice_take(split->remaining, index.value);
    const struct Slice after = slice_drop(split->remaining, index.value + split->delimiter.length);
    split->remaining = split->reverse ? before : after;
    return option_slice_some(split->reverse ? after : before);
}

static bool is_whitespace(const char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
}

struct Slice slice_triml(const struct Slice slice)
{
    uint64_t start = 0;
    while (start < slice.length && is_whitespace(slice.data[start])) {
        start++;
    }

    return slice_drop(slice, start);
}

struct Slice slice_trimr(const struct Slice slice)
{
    uint64_t end = slice.length;
    while (end > 0 && is_whitespace(slice.data[end - 1])) {
        end--;
    }

    return slice_take(slice, end);
}

struct Slice slice_trim(const struct Slice slice)
{
    return slice_trimr(slice_triml(slice));
}

static bool is_digit(const char c)
{
    return c >= '0' && c <= '9';
}

static bool is_sign(const char c)
{
    return c == '+' || c == '-';
}

static struct OptionU64 parse_digits(const struct Slice digits, const uint64_t max)
{
    if (digits.length == 0) {
        return option_u64_none();
    }

    uint64_t value = 0;
    for (uint64_t i = 0; i < digits.length; i++) {
        if (!is_digit(digits.data[i])) {
            return option_u64_none();
        }

        const uint64_t digit = (uint64_t)(digits.data[i] - '0');
        if (value > (max - digit) / 10) {
            return option_u64_none();
        }
        value = value * 10 + digit;
    }

    return option_u64_some(value);
}

static struct OptionU64 parse_unsigned(const struct Slice slice, const uint64_t max)
{
    return parse_digits(slice_starts_with_cstr(slice, "+") ? slice_drop(slice, 1) : slice, max);
}

static struct OptionI64 parse_signed(const struct Slice slice, const int64_t max)
{
    const bool negative = slice_starts_with_cstr(slice, "-");
    const bool has_sign = negative || slice_starts_with_cstr(slice, "+");
    /* The minimum is -max - 1, so the magnitude limit depends on the sign. */
    const uint64_t limit = negative ? (uint64_t)max + 1 : (uint64_t)max;

    const struct OptionU64 magnitude = parse_digits(has_sign ? slice_drop(slice, 1) : slice, limit);
    if (!magnitude.some) {
        return (struct OptionI64) { .some = false, .value = 0 };
    }

    return (struct OptionI64) {
        .some = true,
        .value = negative ? (int64_t)(0 - magnitude.value) : (int64_t)magnitude.value
    };
}

struct OptionI8 slice_to_i8(const struct Slice slice)
{
    const struct OptionI64 parsed = parse_signed(slice, INT8_MAX);
    return (struct OptionI8) { .some = parsed.some, .value = (int8_t)parsed.value };
}

struct OptionI16 slice_to_i16(const struct Slice slice)
{
    const struct OptionI64 parsed = parse_signed(slice, INT16_MAX);
    return (struct OptionI16) { .some = parsed.some, .value = (int16_t)parsed.value };
}

struct OptionI32 slice_to_i32(const struct Slice slice)
{
    const struct OptionI64 parsed = parse_signed(slice, INT32_MAX);
    return (struct OptionI32) { .some = parsed.some, .value = (int32_t)parsed.value };
}

struct OptionI64 slice_to_i64(const struct Slice slice)
{
    const struct OptionI64 parsed = parse_signed(slice, INT64_MAX);
    return (struct OptionI64) { .some = parsed.some, .value = (int64_t)parsed.value };
}

struct OptionU8 slice_to_u8(const struct Slice slice)
{
    const struct OptionU64 parsed = parse_unsigned(slice, UINT8_MAX);
    return (struct OptionU8) { .some = parsed.some, .value = (uint8_t)parsed.value };
}

struct OptionU16 slice_to_u16(const struct Slice slice)
{
    const struct OptionU64 parsed = parse_unsigned(slice, UINT16_MAX);
    return (struct OptionU16) { .some = parsed.some, .value = (uint16_t)parsed.value };
}

struct OptionU32 slice_to_u32(const struct Slice slice)
{
    const struct OptionU64 parsed = parse_unsigned(slice, UINT32_MAX);
    return (struct OptionU32) { .some = parsed.some, .value = (uint32_t)parsed.value };
}

struct OptionU64 slice_to_u64(const struct Slice slice)
{
    return parse_unsigned(slice, UINT64_MAX);
}

static uint64_t skip_digits(const struct Slice slice, uint64_t index)
{
    while (index < slice.length && is_digit(slice.data[index])) {
        index++;
    }

    return index;
}

static bool is_decimal_float(const struct Slice slice)
{
    /* Checked up front because strtod also accepts whitespace, inf, nan and hex. */
    uint64_t index = 0;
    if (index < slice.length && is_sign(slice.data[index])) {
        index++;
    }

    const uint64_t whole_start = index;
    index = skip_digits(slice, index);
    uint64_t digit_count = index - whole_start;

    if (index < slice.length && slice.data[index] == '.') {
        const uint64_t fraction_start = index + 1;
        index = skip_digits(slice, fraction_start);
        digit_count += index - fraction_start;
    }

    if (digit_count == 0) {
        return false;
    }

    if (index < slice.length && (slice.data[index] == 'e' || slice.data[index] == 'E')) {
        index++;
        if (index < slice.length && is_sign(slice.data[index])) {
            index++;
        }

        const uint64_t exponent_start = index;
        index = skip_digits(slice, index);
        if (index == exponent_start) {
            return false;
        }
    }

    return index == slice.length;
}

enum { FLOAT_TEXT_CAPACITY = 128 };

static bool copy_float_text(const struct Slice slice, char buffer[FLOAT_TEXT_CAPACITY])
{
    if (slice.length >= FLOAT_TEXT_CAPACITY || !is_decimal_float(slice)) {
        return false;
    }

    /* strtod needs a null terminator, which a slice may not have. */
    slicef(slice, buffer);
    return true;
}

struct OptionF32 slice_to_f32(const struct Slice slice)
{
    char text[FLOAT_TEXT_CAPACITY];
    if (!copy_float_text(slice, text)) {
        return (struct OptionF32) { .some = false, .value = 0 };
    }

    char* end;
    const float value = strtof(text, &end);
    const bool overflowed = value == HUGE_VALF || value == -HUGE_VALF;
    return (struct OptionF32) { .some = *end == '\0' && !overflowed, .value = value };
}

struct OptionF64 slice_to_f64(const struct Slice slice)
{
    char text[FLOAT_TEXT_CAPACITY];
    if (!copy_float_text(slice, text)) {
        return (struct OptionF64) { .some = false, .value = 0 };
    }

    char* end;
    const double value = strtod(text, &end);
    const bool overflowed = value == HUGE_VAL || value == -HUGE_VAL;
    return (struct OptionF64) { .some = *end == '\0' && !overflowed, .value = value };
}

/* Only used by asserts, so it goes unused under NDEBUG. */
__attribute__((unused))
static bool ranges_overlap(const char* a, const uint64_t a_length, const char* b, const uint64_t b_length)
{
    if (a_length == 0 || b_length == 0) {
        return false;
    }

    const uintptr_t a_start = (uintptr_t)a;
    const uintptr_t b_start = (uintptr_t)b;
    return a_start < b_start + b_length && b_start < a_start + a_length;
}

struct OptionU64 slice_replace_length(const struct Slice slice, const struct Slice from, const struct Slice to)
{
    assert(from.length > 0);

    uint64_t match_count = 0;
    struct Slice remaining = slice;
    struct OptionU64 index = slice_index_of(remaining, from);
    while (index.some) {
        match_count++;
        remaining = slice_drop(remaining, index.value + from.length);
        index = slice_index_of(remaining, from);
    }

    const uint64_t kept_length = slice.length - match_count * from.length;
    if (match_count > 0 && to.length > (PTRDIFF_MAX - kept_length) / match_count) {
        return option_u64_none();
    }

    return option_u64_some(kept_length + match_count * to.length);
}

struct OptionU64 slice_replace_length_cstr(const struct Slice slice, const char from[], const char to[])
{
    return slice_replace_length(slice, slice_construct0(from), slice_construct0(to));
}

static char* write_text(char* out, const struct Slice text)
{
    /* memmove because in-place edits copy within one buffer. Empty text may have NULL data. */
    if (text.length > 0) {
        const void* _ = memmove(out, text.data, text.length);
        (void)_;
    }

    return out + text.length;
}

static void write_replaced(const struct Slice source, const struct Slice from, const struct Slice to, char* out)
{
    /*
     * out may overlap source as long as it never passes the unread part of source,
     * which is what slice_replace_mut arranges.
     */
    struct Slice remaining = source;
    struct OptionU64 index = slice_index_of(remaining, from);
    while (index.some) {
        out = write_text(out, slice_take(remaining, index.value));
        out = write_text(out, to);
        remaining = slice_drop(remaining, index.value + from.length);
        index = slice_index_of(remaining, from);
    }

    write_text(out, remaining);
}

struct OptionSlice slice_replace(const struct Slice slice, const struct Slice from, const struct Slice to, char* buffer, const uint64_t capacity)
{
    assert(buffer != NULL || capacity == 0);
    assert(!ranges_overlap(buffer, capacity, slice.data, slice.length));
    assert(!ranges_overlap(buffer, capacity, from.data, from.length));
    assert(!ranges_overlap(buffer, capacity, to.data, to.length));

    const struct OptionU64 new_length = slice_replace_length(slice, from, to);
    if (!new_length.some || new_length.value > capacity) {
        return option_slice_none();
    }

    write_replaced(slice, from, to, buffer);
    return option_slice_some(slice_construct(buffer, new_length.value));
}

struct OptionSlice slice_replace_cstr(const struct Slice slice, const char from[], const char to[], char* buffer, const uint64_t capacity)
{
    return slice_replace(slice, slice_construct0(from), slice_construct0(to), buffer, capacity);
}

struct OptionSlice slice_remove(const struct Slice slice, const struct Slice needle, char* buffer, const uint64_t capacity)
{
    return slice_replace(slice, needle, slice_construct(NULL, 0), buffer, capacity);
}

struct OptionSlice slice_remove_cstr(const struct Slice slice, const char needle[], char* buffer, const uint64_t capacity)
{
    return slice_remove(slice, slice_construct0(needle), buffer, capacity);
}

struct SliceMut slice_mut_construct(char* data, const uint64_t length, const uint64_t capacity)
{
    assert(data != NULL || capacity == 0);
    assert(length <= capacity);
    assert(capacity <= PTRDIFF_MAX); /* catches a negative size passed by mistake */

    return (struct SliceMut) {
        .data = data,
        .length = length,
        .capacity = capacity
    };
}

struct Slice slice_mut_as_slice(const struct SliceMut slice)
{
    return slice_construct(slice.data, slice.length);
}

bool slice_replace_mut(struct SliceMut* slice, const struct Slice from, const struct Slice to)
{
    assert(slice != NULL);
    assert(!ranges_overlap(slice->data, slice->capacity, from.data, from.length));
    assert(!ranges_overlap(slice->data, slice->capacity, to.data, to.length));

    const struct OptionU64 new_length = slice_replace_length(slice_mut_as_slice(*slice), from, to);
    if (!new_length.some || new_length.value > slice->capacity) {
        return false;
    }

    /*
     * If the text grows, first move it to where it will end, so that writing from
     * the start of the buffer never overwrites text that hasn't been read yet.
     */
    const uint64_t shift = new_length.value > slice->length ? new_length.value - slice->length : 0;
    const struct Slice source = slice_construct(slice->data + shift, slice->length);
    write_text(slice->data + shift, slice_mut_as_slice(*slice));

    write_replaced(source, from, to, slice->data);
    slice->length = new_length.value;
    return true;
}

bool slice_replace_mut_cstr(struct SliceMut* slice, const char from[], const char to[])
{
    return slice_replace_mut(slice, slice_construct0(from), slice_construct0(to));
}

void slice_remove_mut(struct SliceMut* slice, const struct Slice needle)
{
    /* Removing text can't exceed the capacity, so this can't fail. */
    const bool replaced = slice_replace_mut(slice, needle, slice_construct(NULL, 0));
    assert(replaced);
    (void)replaced;
}

void slice_remove_mut_cstr(struct SliceMut* slice, const char needle[])
{
    slice_remove_mut(slice, slice_construct0(needle));
}

void slicef(const struct Slice slice, char buffer[slice.length + 1])
{
    assert(buffer != NULL);

    /* An empty slice may have NULL data, which memcpy does not allow. */
    if (slice.length > 0) {
        const void* _ = memcpy(buffer, slice.data, slice.length);
        (void)_;
    }
    buffer[slice.length] = '\0';
}

struct Slice slice_construct0(const char* data)
{
    assert(data != NULL);

    return slice_construct(data, strlen(data));
}

void slice_construct_from_array0(const char* data[], const uint32_t count, struct Slice array[count])
{

    for (uint32_t i = 0; i < count; i++) {
        array[i] = slice_construct0(data[i]);
    }
}

struct OptionSlice option_slice_some(struct Slice value)
{
    return (struct OptionSlice) {
        .some = true,
        .value = value
    };
}

struct OptionSlice option_slice_none(void)
{
    return (struct OptionSlice) {
        .some = false,
        .value = (struct Slice){0}
    };
}

struct OptionU64 option_u64_some(const uint64_t value)
{
    return (struct OptionU64) {
        .some = true,
        .value = value
    };
}

struct OptionU64 option_u64_none(void)
{
    return (struct OptionU64) {
        .some = false,
        .value = 0
    };
}
