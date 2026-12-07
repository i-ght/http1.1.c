/*
 * slice.h: safer, more convenient C strings.
 *
 * A Slice is a pointer and a length. It doesn't own its data, so the data must
 * outlive the slice. Nothing here allocates memory, and slices returned by these
 * functions point into their input unless stated otherwise.
 *
 * "None" means an Option result with some == false.
 *
 * Misuse, such as an out-of-range index, is caught by assert. Building with NDEBUG
 * removes those checks, and misuse is then undefined behaviour.
 *
 * Functions ending in _cstr take a null-terminated C string, which must not be NULL,
 * in place of a Slice argument. Those arguments are read up to the null terminator.
 */

#ifndef _SLICE_H_
#define _SLICE_H_

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>

/* A read-only view of length bytes starting at data. data may be NULL if length is 0. */
struct Slice
{
    const char* data;
    uint64_t length;
};

/* A Slice or None. value is only meaningful if some is true. */
struct OptionSlice
{
    bool some;
    struct Slice value;
};

/* A uint64_t or None. value is only meaningful if some is true. */
struct OptionU64
{
    bool some;
    uint64_t value;
};

/* An int8_t or None. value is only meaningful if some is true. */
struct OptionI8
{
    bool some;
    int8_t value;
};

/* An int16_t or None. value is only meaningful if some is true. */
struct OptionI16
{
    bool some;
    int16_t value;
};

/* An int32_t or None. value is only meaningful if some is true. */
struct OptionI32
{
    bool some;
    int32_t value;
};

/* An int64_t or None. value is only meaningful if some is true. */
struct OptionI64
{
    bool some;
    int64_t value;
};

/* A uint8_t or None. value is only meaningful if some is true. */
struct OptionU8
{
    bool some;
    uint8_t value;
};

/* A uint16_t or None. value is only meaningful if some is true. */
struct OptionU16
{
    bool some;
    uint16_t value;
};

/* A uint32_t or None. value is only meaningful if some is true. */
struct OptionU32
{
    bool some;
    uint32_t value;
};

/* A float or None. value is only meaningful if some is true. */
struct OptionF32
{
    bool some;
    float value;
};

/* A double or None. value is only meaningful if some is true. */
struct OptionF64
{
    bool some;
    double value;
};

/* A writable slice: length bytes in use, out of capacity bytes available. */
struct SliceMut
{
    char* data;
    uint64_t length;
    uint64_t capacity;
};

/*
 * Iterator state for the split functions. Pass it to slice_split_next until that
 * returns None. Pieces point into the original slice; nothing is copied.
 */
struct SliceSplit
{
    struct Slice remaining;
    struct Slice delimiter;
    uint64_t pieces_left;
    bool reverse;
    bool remove_empty;
};

/* Construction. */

/* Makes a slice of length bytes at data. Asserts that data isn't NULL unless length is 0, and that length fits in PTRDIFF_MAX. */
struct Slice slice_construct(const char* data, const uint64_t length);

/* Makes a slice from a null-terminated C string, excluding the terminator. */
struct Slice slice_construct0(const char* data);

/* Fills array with a slice of each of the count null-terminated strings in data. */
void slice_construct_from_array0(const char* data[], const uint32_t count, struct Slice array[count]);

/* Taking parts of a slice. */

/* Returns slice without its first index bytes. Asserts index <= slice.length. */
struct Slice slice_drop(const struct Slice slice, const uint64_t index);

/* Returns the first count bytes of slice. Asserts count <= slice.length. */
struct Slice slice_take(const struct Slice slice, const uint64_t count);

/* Returns the bytes from start up to but not including end. Asserts the range fits inside slice. */
struct Slice slice_subslice(const struct Slice slice, const uint64_t start, const uint64_t end);

/* Returns length bytes beginning at start. Asserts the range fits inside slice. */
struct Slice slice_substr(const struct Slice slice, const uint64_t start, const uint64_t length);

/*
 * Comparison.
 *
 * Comparisons use each slice's full length, including any null bytes inside it, so a
 * slice holding "a\0b" does not equal the C string "a". All empty slices are equal,
 * whether their data is NULL or not.
 */

/* Returns whether a and b hold the same bytes. */
bool slice_equal(const struct Slice a, const struct Slice b);

/* slice_equal with a C string as b. */
bool slice_equal_cstr(const struct Slice a, const char b[]);

/*
 * Orders by unsigned byte value, like memcmp. Test the sign, not an exact value:
 * negative if a sorts first, 0 if equal, positive if b sorts first. A slice sorts
 * before any longer slice it is a prefix of, so "abc" comes before "abcd".
 */
int slice_compare(const struct Slice a, const struct Slice b);

/* slice_compare with a C string as b. */
int slice_compare_cstr(const struct Slice a, const char b[]);

/* Returns whether slice begins with prefix. Every slice starts with an empty slice. */
bool slice_starts_with(const struct Slice slice, const struct Slice prefix);

/* slice_starts_with with a C string as prefix. */
bool slice_starts_with_cstr(const struct Slice slice, const char prefix[]);

/* Returns whether slice finishes with suffix. Every slice ends with an empty slice. */
bool slice_ends_with(const struct Slice slice, const struct Slice suffix);

/* slice_ends_with with a C string as suffix. */
bool slice_ends_with_cstr(const struct Slice slice, const char suffix[]);

/*
 * Case-insensitive comparison.
 *
 * Only ASCII letters match across case, so "\xC3\x89" (E acute) does not match
 * "\xC3\xA9" (e acute). Full Unicode case folding would need lookup tables or a
 * library like ICU.
 */

/* slice_equal, ignoring ASCII case. */
bool slice_equal_ignore_case(const struct Slice a, const struct Slice b);

/* slice_equal_ignore_case with a C string as b. */
bool slice_equal_ignore_case_cstr(const struct Slice a, const char b[]);

/* slice_compare, ordering as if both slices were lowercase, like strcasecmp. */
int slice_compare_ignore_case(const struct Slice a, const struct Slice b);

/* slice_compare_ignore_case with a C string as b. */
int slice_compare_ignore_case_cstr(const struct Slice a, const char b[]);

/* slice_starts_with, ignoring ASCII case. */
bool slice_starts_with_ignore_case(const struct Slice slice, const struct Slice prefix);

/* slice_starts_with_ignore_case with a C string as prefix. */
bool slice_starts_with_ignore_case_cstr(const struct Slice slice, const char prefix[]);

/* slice_ends_with, ignoring ASCII case. */
bool slice_ends_with_ignore_case(const struct Slice slice, const struct Slice suffix);

/* slice_ends_with_ignore_case with a C string as suffix. */
bool slice_ends_with_ignore_case_cstr(const struct Slice slice, const char suffix[]);

/*
 * Searching.
 *
 * Searches use the first match, and an empty needle matches at index 0. Worst case
 * is O(n*m) on repetitive input, but these jump between occurrences of the needle's
 * first byte, so typical text is much faster than that.
 */

/* Returns the part of haystack that matches needle, or None. */
struct OptionSlice slice_find(const struct Slice haystack, const struct Slice needle);

/* slice_find with a C string as needle. */
struct OptionSlice slice_find_cstr(const struct Slice haystack, const char needle[]);

/* Returns the index of needle in haystack, or None. */
struct OptionU64 slice_index_of(const struct Slice haystack, const struct Slice needle);

/* slice_index_of with a C string as needle. */
struct OptionU64 slice_index_of_cstr(const struct Slice haystack, const char needle[]);

/* Returns whether needle occurs in haystack. */
bool slice_contains(const struct Slice haystack, const struct Slice needle);

/* slice_contains with a C string as needle. */
bool slice_contains_cstr(const struct Slice haystack, const char needle[]);

/*
 * Case-insensitive searching.
 *
 * Uses the same ASCII-only matching as case-insensitive comparison. These compare at
 * every position, without the first-byte jump, so they are O(n*m) and may be slower
 * on long inputs.
 */

/*
 * slice_find, ignoring ASCII case. The result is haystack's own text and case, so
 * searching "Hello WORLD" for "world" gives "WORLD".
 */
struct OptionSlice slice_find_ignore_case(const struct Slice haystack, const struct Slice needle);

/* slice_find_ignore_case with a C string as needle. */
struct OptionSlice slice_find_ignore_case_cstr(const struct Slice haystack, const char needle[]);

/* slice_index_of, ignoring ASCII case. */
struct OptionU64 slice_index_of_ignore_case(const struct Slice haystack, const struct Slice needle);

/* slice_index_of_ignore_case with a C string as needle. */
struct OptionU64 slice_index_of_ignore_case_cstr(const struct Slice haystack, const char needle[]);

/* slice_contains, ignoring ASCII case. */
bool slice_contains_ignore_case(const struct Slice haystack, const struct Slice needle);

/* slice_contains_ignore_case with a C string as needle. */
bool slice_contains_ignore_case_cstr(const struct Slice haystack, const char needle[]);

/*
 * Splitting.
 *
 * These return an iterator; read the pieces with slice_split_next. The delimiter must
 * not be empty, which is asserted, and must outlive the iterator. An input with no
 * delimiter yields one piece, so an empty input yields one empty piece.
 */

/* Splits on every delimiter, yielding the pieces first to last. */
struct SliceSplit slice_split(const struct Slice slice, const struct Slice delimiter);

/* slice_split with a C string as delimiter. */
struct SliceSplit slice_split_cstr(const struct Slice slice, const char delimiter[]);

/* Splits on every delimiter, yielding the pieces last to first. */
struct SliceSplit slice_rsplit(const struct Slice slice, const struct Slice delimiter);

/* slice_rsplit with a C string as delimiter. */
struct SliceSplit slice_rsplit_cstr(const struct Slice slice, const char delimiter[]);

/*
 * Yields at most n pieces, first to last. The last piece holds whatever is left,
 * delimiters included. n == 0 yields nothing.
 */
struct SliceSplit slice_splitn(const struct Slice slice, const struct Slice delimiter, const uint64_t n);

/* slice_splitn with a C string as delimiter. */
struct SliceSplit slice_splitn_cstr(const struct Slice slice, const char delimiter[], const uint64_t n);

/*
 * Yields at most n pieces, last to first. The last piece yielded holds whatever is
 * left, delimiters included. n == 0 yields nothing.
 */
struct SliceSplit slice_rsplitn(const struct Slice slice, const struct Slice delimiter, const uint64_t n);

/* slice_rsplitn with a C string as delimiter. */
struct SliceSplit slice_rsplitn_cstr(const struct Slice slice, const char delimiter[], const uint64_t n);

/*
 * Splitting without empty pieces.
 *
 * These never yield an empty piece, so an input of only delimiters yields nothing. n
 * counts only the pieces actually yielded. The last piece keeps its inner delimiters,
 * but not those next to the previous piece.
 */

/* slice_split, skipping empty pieces. */
struct SliceSplit slice_split_remove_empty(const struct Slice slice, const struct Slice delimiter);

/* slice_split_remove_empty with a C string as delimiter. */
struct SliceSplit slice_split_remove_empty_cstr(const struct Slice slice, const char delimiter[]);

/* slice_rsplit, skipping empty pieces. */
struct SliceSplit slice_rsplit_remove_empty(const struct Slice slice, const struct Slice delimiter);

/* slice_rsplit_remove_empty with a C string as delimiter. */
struct SliceSplit slice_rsplit_remove_empty_cstr(const struct Slice slice, const char delimiter[]);

/* slice_splitn, skipping empty pieces. */
struct SliceSplit slice_splitn_remove_empty(const struct Slice slice, const struct Slice delimiter, const uint64_t n);

/* slice_splitn_remove_empty with a C string as delimiter. */
struct SliceSplit slice_splitn_remove_empty_cstr(const struct Slice slice, const char delimiter[], const uint64_t n);

/* slice_rsplitn, skipping empty pieces. */
struct SliceSplit slice_rsplitn_remove_empty(const struct Slice slice, const struct Slice delimiter, const uint64_t n);

/* slice_rsplitn_remove_empty with a C string as delimiter. */
struct SliceSplit slice_rsplitn_remove_empty_cstr(const struct Slice slice, const char delimiter[], const uint64_t n);

/* Returns the next piece, or None once there are no more. */
struct OptionSlice slice_split_next(struct SliceSplit* split);

/*
 * Trimming.
 *
 * These remove ASCII whitespace only: space, \t, \n, \v, \f and \r. An all-whitespace
 * input gives an empty slice.
 */

/* Removes whitespace from both ends. */
struct Slice slice_trim(const struct Slice slice);

/* Removes whitespace from the start. */
struct Slice slice_triml(const struct Slice slice);

/* Removes whitespace from the end. */
struct Slice slice_trimr(const struct Slice slice);

/*
 * Integer conversion.
 *
 * These read the whole slice, in base 10. They return None for empty input,
 * out-of-range values, or anything else in the slice, including whitespace; trim
 * first if needed. A leading + is allowed, and - only on signed types.
 */

/* Converts to int8_t. */
struct OptionI8 slice_to_i8(const struct Slice slice);

/* Converts to int16_t. */
struct OptionI16 slice_to_i16(const struct Slice slice);

/* Converts to int32_t. */
struct OptionI32 slice_to_i32(const struct Slice slice);

/* Converts to int64_t. */
struct OptionI64 slice_to_i64(const struct Slice slice);

/* Converts to uint8_t. */
struct OptionU8 slice_to_u8(const struct Slice slice);

/* Converts to uint16_t. */
struct OptionU16 slice_to_u16(const struct Slice slice);

/* Converts to uint32_t. */
struct OptionU32 slice_to_u32(const struct Slice slice);

/* Converts to uint64_t. */
struct OptionU64 slice_to_u64(const struct Slice slice);

/*
 * Float conversion.
 *
 * These accept [+-]digits[.digits][e[+-]digits], with a digit on at least one side of
 * the point. No inf, nan or hex, and None if the value overflows; a value too small to
 * represent gives 0 or the nearest subnormal. Limited to 127 bytes of text. They use
 * strtof and strtod, so after setlocale selects a locale whose decimal point is a
 * comma, "1.5" returns None.
 */

/* Converts to float. */
struct OptionF32 slice_to_f32(const struct Slice slice);

/* Converts to double. */
struct OptionF64 slice_to_f64(const struct Slice slice);

/*
 * Replacing and removing, leaving the input alone.
 *
 * These act on every non-overlapping match, left to right, and write the result to
 * buffer. They return None and write nothing if the result is larger than capacity.
 * The result points at buffer and is not null terminated. from and needle must not be
 * empty, and buffer must not overlap slice, from or to; both are asserted.
 */

/* Writes slice to buffer with each from replaced by to. */
struct OptionSlice slice_replace(const struct Slice slice, const struct Slice from, const struct Slice to, char* buffer, const uint64_t capacity);

/* slice_replace with C strings as from and to. */
struct OptionSlice slice_replace_cstr(const struct Slice slice, const char from[], const char to[], char* buffer, const uint64_t capacity);

/* Writes slice to buffer without any needle. A capacity of slice.length is always enough. */
struct OptionSlice slice_remove(const struct Slice slice, const struct Slice needle, char* buffer, const uint64_t capacity);

/* slice_remove with a C string as needle. */
struct OptionSlice slice_remove_cstr(const struct Slice slice, const char needle[], char* buffer, const uint64_t capacity);

/* Returns the capacity slice_replace needs, or None if it's too large to represent. */
struct OptionU64 slice_replace_length(const struct Slice slice, const struct Slice from, const struct Slice to);

/* slice_replace_length with C strings as from and to. */
struct OptionU64 slice_replace_length_cstr(const struct Slice slice, const char from[], const char to[]);

/*
 * Replacing and removing in place.
 *
 * These act on every non-overlapping match, left to right. from and needle must not
 * be empty, and from, to and needle must not point into the buffer; both are asserted.
 * Slices taken from the buffer earlier no longer describe the new text once it is
 * edited.
 */

/*
 * Makes a writable slice from a buffer of capacity bytes, whose first length bytes
 * hold the text. Asserts length <= capacity, that data isn't NULL unless capacity is
 * 0, and that capacity fits in PTRDIFF_MAX.
 */
struct SliceMut slice_mut_construct(char* data, const uint64_t length, const uint64_t capacity);

/* Returns a read-only view of the text in slice. */
struct Slice slice_mut_as_slice(const struct SliceMut slice);

/* Replaces each from with to. Returns false and changes nothing if the result won't fit. */
bool slice_replace_mut(struct SliceMut* slice, const struct Slice from, const struct Slice to);

/* slice_replace_mut with C strings as from and to. */
bool slice_replace_mut_cstr(struct SliceMut* slice, const char from[], const char to[]);

/* Removes every needle. */
void slice_remove_mut(struct SliceMut* slice, const struct Slice needle);

/* slice_remove_mut with a C string as needle. */
void slice_remove_mut_cstr(struct SliceMut* slice, const char needle[]);

/* Copying out. */

/* Copies slice to buffer, adding a null terminator. buffer must hold slice.length + 1 bytes. */
void slicef(const struct Slice slice, char buffer[slice.length + 1]);

/* Option constructors. */

/* Returns an OptionSlice holding value. */
struct OptionSlice option_slice_some(struct Slice value);

/* Returns an OptionSlice holding None; its value is an empty slice with NULL data. */
struct OptionSlice option_slice_none(void);

/* Returns an OptionU64 holding value. */
struct OptionU64 option_u64_some(const uint64_t value);

/* Returns an OptionU64 holding None. */
struct OptionU64 option_u64_none(void);

#endif
