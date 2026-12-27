/* SPDX-License-Identifier: BSD-2-Clause */
/*
   LZ4 - Fast LZ compression algorithm
   Copyright (C) 2011-2023, Yann Collet.

   BSD 2-Clause License (http://www.opensource.org/licenses/bsd-license.php)

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions are
   met:

       * Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
       * Redistributions in binary form must reproduce the above
   copyright notice, this list of conditions and the following disclaimer
   in the documentation and/or other materials provided with the
   distribution.

   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
   "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
   LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
   A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
   OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
   LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
   DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
   THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
   (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
   OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

   You can contact the author at :
    - LZ4 homepage : http://www.lz4.org
    - LZ4 source repository : https://github.com/lz4/lz4
*/

/* Private, experimental full-block decoder from LZ4 1.10.0.
 * Source: lib/lz4/lz4.c, commit f4cd87f8fc563eca37012a2985518c70887a3b66
 * Keep the upstream decoder body and fast-loop helpers intact.
 * Only scalar C; no new public API, streaming state or exports.
 * Use kernel types and builtin memory operations rather than libc.
 */
#ifndef _CRYPTO_LZ4_PRIVATE_DECODER_H
#define _CRYPTO_LZ4_PRIVATE_DECODER_H

#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/string.h>

#define MUNCH_LZ4_FORCE_INLINE static __always_inline
#define MUNCH_LZ4_FORCE_O2
#define MUNCH_LZ4_FAST_DEC_LOOP 1
#define MUNCH_LZ4_memcpy(d, s, n) __builtin_memcpy((d), (s), (n))
#define MUNCH_LZ4_memmove(d, s, n) __builtin_memmove((d), (s), (n))
#define MUNCH_MEM_INIT(p, v, n) __builtin_memset((p), (v), (n))
#define MUNCH_assert(c) ((void)0)
#define MUNCH_DEBUGLOG(l, ...) {}
#define MUNCH_LZ4_STATIC_ASSERT(c) { enum { LZ4_static_assert = 1 / (int)(!!(c)) }; }
#define MUNCH_MIN(a, b) ((a) < (b) ? (a) : (b))

typedef uint8_t BYTE;
typedef uint16_t U16;
typedef uint32_t U32;
typedef uintptr_t uptrval;

#define MUNCH_MINMATCH 4

#define MUNCH_WILDCOPYLENGTH 8
#define MUNCH_LASTLITERALS   5   /* see ../doc/lz4_Block_format.md#parsing-restrictions */
#define MUNCH_MFLIMIT       12   /* see ../doc/lz4_Block_format.md#parsing-restrictions */
#define MUNCH_MATCH_SAFEGUARD_DISTANCE  ((2*MUNCH_WILDCOPYLENGTH) - MUNCH_MINMATCH)   /* ensure it's possible to write 2 x wildcopyLength without overflowing output buffer */
#define MUNCH_FASTLOOP_SAFE_DISTANCE 64
#define MUNCH_KB *(1 <<10)
#define MUNCH_ML_BITS  4
#define MUNCH_ML_MASK  ((1U<<MUNCH_ML_BITS)-1)
#define MUNCH_RUN_BITS (8-MUNCH_ML_BITS)
#define MUNCH_RUN_MASK ((1U<<MUNCH_RUN_BITS)-1)

static unsigned LZ4_isLittleEndian(void)
{
    const union { U32 u; BYTE c[4]; } one = { 1 };   /* don't use static : performance detrimental */
    return one.c[0];
}

static U16 LZ4_read16(const void* memPtr)
{
    U16 val; MUNCH_LZ4_memcpy(&val, memPtr, sizeof(val)); return val;
}

static void LZ4_write32(void* memPtr, U32 value)
{
    MUNCH_LZ4_memcpy(memPtr, &value, sizeof(value));
}

static U16 LZ4_readLE16(const void* memPtr)
{
    if (LZ4_isLittleEndian()) {
        return LZ4_read16(memPtr);
    } else {
        const BYTE* p = (const BYTE*)memPtr;
        return (U16)((U16)p[0] | (p[1]<<8));
    }
}

/* customized variant of memcpy, which can overwrite up to 8 bytes beyond dstEnd */
MUNCH_LZ4_FORCE_INLINE
void LZ4_wildCopy8(void* dstPtr, const void* srcPtr, void* dstEnd)
{
    BYTE* d = (BYTE*)dstPtr;
    const BYTE* s = (const BYTE*)srcPtr;
    BYTE* const e = (BYTE*)dstEnd;

    do { MUNCH_LZ4_memcpy(d,s,8); d+=8; s+=8; } while (d<e);
}

static const unsigned inc32table[8] = {0, 1, 2,  1,  0,  4, 4, 4};
static const int      dec64table[8] = {0, 0, 0, -1, -4,  1, 2, 3};


#ifndef MUNCH_LZ4_FAST_DEC_LOOP
#  if defined __i386__ || defined _M_IX86 || defined __x86_64__ || defined _M_X64
#    define MUNCH_LZ4_FAST_DEC_LOOP 1
#  elif defined(__aarch64__) && defined(__APPLE__)
#    define MUNCH_LZ4_FAST_DEC_LOOP 1
#  elif defined(__aarch64__) && !defined(__clang__)
     /* On non-Apple aarch64, we disable this optimization for clang because
      * on certain mobile chipsets, performance is reduced with clang. For
      * more information refer to https://github.com/lz4/lz4/pull/707 */
#    define MUNCH_LZ4_FAST_DEC_LOOP 1
#  else
#    define MUNCH_LZ4_FAST_DEC_LOOP 0
#  endif
#endif

#if MUNCH_LZ4_FAST_DEC_LOOP

MUNCH_LZ4_FORCE_INLINE void
LZ4_memcpy_using_offset_base(BYTE* dstPtr, const BYTE* srcPtr, BYTE* dstEnd, const size_t offset)
{
    MUNCH_assert(srcPtr + offset == dstPtr);
    if (offset < 8) {
        LZ4_write32(dstPtr, 0);   /* silence an msan warning when offset==0 */
        dstPtr[0] = srcPtr[0];
        dstPtr[1] = srcPtr[1];
        dstPtr[2] = srcPtr[2];
        dstPtr[3] = srcPtr[3];
        srcPtr += inc32table[offset];
        MUNCH_LZ4_memcpy(dstPtr+4, srcPtr, 4);
        srcPtr -= dec64table[offset];
        dstPtr += 8;
    } else {
        MUNCH_LZ4_memcpy(dstPtr, srcPtr, 8);
        dstPtr += 8;
        srcPtr += 8;
    }

    LZ4_wildCopy8(dstPtr, srcPtr, dstEnd);
}

/* customized variant of memcpy, which can overwrite up to 32 bytes beyond dstEnd
 * this version copies two times 16 bytes (instead of one time 32 bytes)
 * because it must be compatible with offsets >= 16. */
MUNCH_LZ4_FORCE_INLINE void
LZ4_wildCopy32(void* dstPtr, const void* srcPtr, void* dstEnd)
{
    BYTE* d = (BYTE*)dstPtr;
    const BYTE* s = (const BYTE*)srcPtr;
    BYTE* const e = (BYTE*)dstEnd;

    do { MUNCH_LZ4_memcpy(d,s,16); MUNCH_LZ4_memcpy(d+16,s+16,16); d+=32; s+=32; } while (d<e);
}

/* LZ4_memcpy_using_offset()  presumes :
 * - dstEnd >= dstPtr + MUNCH_MINMATCH
 * - there is at least 12 bytes available to write after dstEnd */
MUNCH_LZ4_FORCE_INLINE void
LZ4_memcpy_using_offset(BYTE* dstPtr, const BYTE* srcPtr, BYTE* dstEnd, const size_t offset)
{
    BYTE v[8];

    MUNCH_assert(dstEnd >= dstPtr + MUNCH_MINMATCH);

    switch(offset) {
    case 1:
        MUNCH_MEM_INIT(v, *srcPtr, 8);
        break;
    case 2:
        MUNCH_LZ4_memcpy(v, srcPtr, 2);
        MUNCH_LZ4_memcpy(&v[2], srcPtr, 2);
#if defined(_MSC_VER) && (_MSC_VER <= 1937) /* MSVC 2022 ver 17.7 or earlier */
#  pragma warning(push)
#  pragma warning(disable : 6385) /* warning C6385: Reading invalid data from 'v'. */
#endif
        MUNCH_LZ4_memcpy(&v[4], v, 4);
#if defined(_MSC_VER) && (_MSC_VER <= 1937) /* MSVC 2022 ver 17.7 or earlier */
#  pragma warning(pop)
#endif
        break;
    case 4:
        MUNCH_LZ4_memcpy(v, srcPtr, 4);
        MUNCH_LZ4_memcpy(&v[4], srcPtr, 4);
        break;
    default:
        LZ4_memcpy_using_offset_base(dstPtr, srcPtr, dstEnd, offset);
        return;
    }

    MUNCH_LZ4_memcpy(dstPtr, v, 8);
    dstPtr += 8;
    while (dstPtr < dstEnd) {
        MUNCH_LZ4_memcpy(dstPtr, v, 8);
        dstPtr += 8;
    }
}
#endif

typedef enum { noDict = 0, withPrefix64k, usingExtDict, usingDictCtx } dict_directive;

typedef enum { decode_full_block = 0, partial_decode = 1 } earlyEnd_directive;

/* Read the variable-length literal or match length.
 *
 * @ip : input pointer
 * @ilimit : position after which if length is not decoded, the input is necessarily corrupted.
 * @initial_check - check ip >= ipmax before start of loop.  Returns initial_error if so.
 * @error (output) - error code.  Must be set to 0 before call.
**/
typedef size_t Rvl_t;
static const Rvl_t rvl_error = (Rvl_t)(-1);
MUNCH_LZ4_FORCE_INLINE Rvl_t
read_variable_length(const BYTE** ip, const BYTE* ilimit,
                     int initial_check)
{
    Rvl_t s, length = 0;
    MUNCH_assert(ip != NULL);
    MUNCH_assert(*ip !=  NULL);
    MUNCH_assert(ilimit != NULL);
    if (initial_check && unlikely((*ip) >= ilimit)) {    /* read limit reached */
        return rvl_error;
    }
    s = **ip;
    (*ip)++;
    length += s;
    if (unlikely((*ip) > ilimit)) {    /* read limit reached */
        return rvl_error;
    }
    /* accumulator overflow detection (32-bit mode only) */
    if ((sizeof(length) < 8) && unlikely(length > ((Rvl_t)(-1)/2)) ) {
        return rvl_error;
    }
    if (likely(s != 255)) return length;
    do {
        s = **ip;
        (*ip)++;
        length += s;
        if (unlikely((*ip) > ilimit)) {    /* read limit reached */
            return rvl_error;
        }
        /* accumulator overflow detection (32-bit mode only) */
        if ((sizeof(length) < 8) && unlikely(length > ((Rvl_t)(-1)/2)) ) {
            return rvl_error;
        }
    } while (s == 255);

    return length;
}

/*! LZ4_decompress_generic() :
 *  This generic decompression function covers all use cases.
 *  It shall be instantiated several times, using different sets of directives.
 *  Note that it is important for performance that this function really get inlined,
 *  in order to remove useless branches during compilation optimization.
 */
MUNCH_LZ4_FORCE_INLINE int
LZ4_decompress_generic(
                 const char* const src,
                 char* const dst,
                 int srcSize,
                 int outputSize,         /* If endOnInput==endOnInputSize, this value is `dstCapacity` */

                 earlyEnd_directive partialDecoding,  /* full, partial */
                 dict_directive dict,                 /* noDict, withPrefix64k, usingExtDict */
                 const BYTE* const lowPrefix,  /* always <= dst, == dst when no prefix */
                 const BYTE* const dictStart,  /* only if dict==usingExtDict */
                 const size_t dictSize         /* note : = 0 if noDict */
                 )
{
    if ((src == NULL) || (outputSize < 0)) { return -1; }

    {   const BYTE* ip = (const BYTE*) src;
        const BYTE* const iend = ip + srcSize;

        BYTE* op = (BYTE*) dst;
        BYTE* const oend = op + outputSize;
        BYTE* cpy;

        const BYTE* const dictEnd = (dictStart == NULL) ? NULL : dictStart + dictSize;

        const int checkOffset = (dictSize < (int)(64 MUNCH_KB));


        /* Set up the "end" pointers for the shortcut. */
        const BYTE* const shortiend = iend - 14 /*maxLL*/ - 2 /*offset*/;
        const BYTE* const shortoend = oend - 14 /*maxLL*/ - 18 /*maxML*/;

        const BYTE* match;
        size_t offset;
        unsigned token;
        size_t length;


        MUNCH_DEBUGLOG(5, "LZ4_decompress_generic (srcSize:%i, dstSize:%i)", srcSize, outputSize);

        /* Special cases */
        MUNCH_assert(lowPrefix <= op);
        if (unlikely(outputSize==0)) {
            /* Empty output buffer */
            if (partialDecoding) return 0;
            return ((srcSize==1) && (*ip==0)) ? 0 : -1;
        }
        if (unlikely(srcSize==0)) { return -1; }

    /* MUNCH_LZ4_FAST_DEC_LOOP:
     * designed for modern OoO performance cpus,
     * where copying reliably 32-bytes is preferable to an unpredictable branch.
     * note : fast loop may show a regression for some client arm chips. */
#if MUNCH_LZ4_FAST_DEC_LOOP
        if ((oend - op) < MUNCH_FASTLOOP_SAFE_DISTANCE) {
            MUNCH_DEBUGLOG(6, "move to safe decode loop");
            goto safe_decode;
        }

        /* Fast loop : decode sequences as long as output < oend-MUNCH_FASTLOOP_SAFE_DISTANCE */
        MUNCH_DEBUGLOG(6, "using fast decode loop");
        while (1) {
            /* Main fastloop assertion: We can always wildcopy MUNCH_FASTLOOP_SAFE_DISTANCE */
            MUNCH_assert(oend - op >= MUNCH_FASTLOOP_SAFE_DISTANCE);
            MUNCH_assert(ip < iend);
            token = *ip++;
            length = token >> MUNCH_ML_BITS;  /* literal length */
            MUNCH_DEBUGLOG(7, "blockPos%6u: litLength token = %u", (unsigned)(op-(BYTE*)dst), (unsigned)length);

            /* decode literal length */
            if (length == MUNCH_RUN_MASK) {
                size_t const addl = read_variable_length(&ip, iend-MUNCH_RUN_MASK, 1);
                if (addl == rvl_error) {
                    MUNCH_DEBUGLOG(6, "error reading long literal length");
                    goto _output_error;
                }
                length += addl;
                if (unlikely((uptrval)(op)+length<(uptrval)(op))) { goto _output_error; } /* overflow detection */
                if (unlikely((uptrval)(ip)+length<(uptrval)(ip))) { goto _output_error; } /* overflow detection */

                /* copy literals */
                MUNCH_LZ4_STATIC_ASSERT(MUNCH_MFLIMIT >= MUNCH_WILDCOPYLENGTH);
                if ((op+length>oend-32) || (ip+length>iend-32)) { goto safe_literal_copy; }
                LZ4_wildCopy32(op, ip, op+length);
                ip += length; op += length;
            } else if (ip <= iend-(16 + 1/*max lit + offset + nextToken*/)) {
                /* We don't need to check oend, since we check it once for each loop below */
                MUNCH_DEBUGLOG(7, "copy %u bytes in a 16-bytes stripe", (unsigned)length);
                /* Literals can only be <= 14, but hope compilers optimize better when copy by a register size */
                MUNCH_LZ4_memcpy(op, ip, 16);
                ip += length; op += length;
            } else {
                goto safe_literal_copy;
            }

            /* get offset */
            offset = LZ4_readLE16(ip); ip+=2;
            MUNCH_DEBUGLOG(6, "blockPos%6u: offset = %u", (unsigned)(op-(BYTE*)dst), (unsigned)offset);
            match = op - offset;
            MUNCH_assert(match <= op);  /* overflow check */

            /* get matchlength */
            length = token & MUNCH_ML_MASK;
            MUNCH_DEBUGLOG(7, "  match length token = %u (len==%u)", (unsigned)length, (unsigned)length+MUNCH_MINMATCH);

            if (length == MUNCH_ML_MASK) {
                size_t const addl = read_variable_length(&ip, iend - MUNCH_LASTLITERALS + 1, 0);
                if (addl == rvl_error) {
                    MUNCH_DEBUGLOG(5, "error reading long match length");
                    goto _output_error;
                }
                length += addl;
                length += MUNCH_MINMATCH;
                MUNCH_DEBUGLOG(7, "  long match length == %u", (unsigned)length);
                if (unlikely((uptrval)(op)+length<(uptrval)op)) { goto _output_error; } /* overflow detection */
                if (op + length >= oend - MUNCH_FASTLOOP_SAFE_DISTANCE) {
                    goto safe_match_copy;
                }
            } else {
                length += MUNCH_MINMATCH;
                if (op + length >= oend - MUNCH_FASTLOOP_SAFE_DISTANCE) {
                    MUNCH_DEBUGLOG(7, "moving to safe_match_copy (ml==%u)", (unsigned)length);
                    goto safe_match_copy;
                }

                /* Fastpath check: skip LZ4_wildCopy32 when true */
                if ((dict == withPrefix64k) || (match >= lowPrefix)) {
                    if (offset >= 8) {
                        MUNCH_assert(match >= lowPrefix);
                        MUNCH_assert(match <= op);
                        MUNCH_assert(op + 18 <= oend);

                        MUNCH_LZ4_memcpy(op, match, 8);
                        MUNCH_LZ4_memcpy(op+8, match+8, 8);
                        MUNCH_LZ4_memcpy(op+16, match+16, 2);
                        op += length;
                        continue;
            }   }   }

            if ( checkOffset && (unlikely(match + dictSize < lowPrefix)) ) {
                MUNCH_DEBUGLOG(5, "Error : pos=%zi, offset=%zi => outside buffers", op-lowPrefix, op-match);
                goto _output_error;
            }
            /* match starting within external dictionary */
            if ((dict==usingExtDict) && (match < lowPrefix)) {
                MUNCH_assert(dictEnd != NULL);
                if (unlikely(op+length > oend-MUNCH_LASTLITERALS)) {
                    if (partialDecoding) {
                        MUNCH_DEBUGLOG(7, "partialDecoding: dictionary match, close to dstEnd");
                        length = MUNCH_MIN(length, (size_t)(oend-op));
                    } else {
                        MUNCH_DEBUGLOG(6, "end-of-block condition violated")
                        goto _output_error;
                }   }

                if (length <= (size_t)(lowPrefix-match)) {
                    /* match fits entirely within external dictionary : just copy */
                    MUNCH_LZ4_memmove(op, dictEnd - (lowPrefix-match), length);
                    op += length;
                } else {
                    /* match stretches into both external dictionary and current block */
                    size_t const copySize = (size_t)(lowPrefix - match);
                    size_t const restSize = length - copySize;
                    MUNCH_LZ4_memcpy(op, dictEnd - copySize, copySize);
                    op += copySize;
                    if (restSize > (size_t)(op - lowPrefix)) {  /* overlap copy */
                        BYTE* const endOfMatch = op + restSize;
                        const BYTE* copyFrom = lowPrefix;
                        while (op < endOfMatch) { *op++ = *copyFrom++; }
                    } else {
                        MUNCH_LZ4_memcpy(op, lowPrefix, restSize);
                        op += restSize;
                }   }
                continue;
            }

            /* copy match within block */
            cpy = op + length;

            MUNCH_assert((op <= oend) && (oend-op >= 32));
            if (unlikely(offset<16)) {
                LZ4_memcpy_using_offset(op, match, cpy, offset);
            } else {
                LZ4_wildCopy32(op, match, cpy);
            }

            op = cpy;   /* wildcopy correction */
        }
    safe_decode:
#endif

        /* Main Loop : decode remaining sequences where output < MUNCH_FASTLOOP_SAFE_DISTANCE */
        MUNCH_DEBUGLOG(6, "using safe decode loop");
        while (1) {
            MUNCH_assert(ip < iend);
            token = *ip++;
            length = token >> MUNCH_ML_BITS;  /* literal length */
            MUNCH_DEBUGLOG(7, "blockPos%6u: litLength token = %u", (unsigned)(op-(BYTE*)dst), (unsigned)length);

            /* A two-stage shortcut for the most common case:
             * 1) If the literal length is 0..14, and there is enough space,
             * enter the shortcut and copy 16 bytes on behalf of the literals
             * (in the fast mode, only 8 bytes can be safely copied this way).
             * 2) Further if the match length is 4..18, copy 18 bytes in a similar
             * manner; but we ensure that there's enough space in the output for
             * those 18 bytes earlier, upon entering the shortcut (in other words,
             * there is a combined check for both stages).
             */
            if ( (length != MUNCH_RUN_MASK)
                /* strictly "less than" on input, to re-enter the loop with at least one byte */
              && likely((ip < shortiend) & (op <= shortoend)) ) {
                /* Copy the literals */
                MUNCH_LZ4_memcpy(op, ip, 16);
                op += length; ip += length;

                /* The second stage: prepare for match copying, decode full info.
                 * If it doesn't work out, the info won't be wasted. */
                length = token & MUNCH_ML_MASK; /* match length */
                MUNCH_DEBUGLOG(7, "blockPos%6u: matchLength token = %u (len=%u)", (unsigned)(op-(BYTE*)dst), (unsigned)length, (unsigned)length + 4);
                offset = LZ4_readLE16(ip); ip += 2;
                match = op - offset;
                MUNCH_assert(match <= op); /* check overflow */

                /* Do not deal with overlapping matches. */
                if ( (length != MUNCH_ML_MASK)
                  && (offset >= 8)
                  && (dict==withPrefix64k || match >= lowPrefix) ) {
                    /* Copy the match. */
                    MUNCH_LZ4_memcpy(op + 0, match + 0, 8);
                    MUNCH_LZ4_memcpy(op + 8, match + 8, 8);
                    MUNCH_LZ4_memcpy(op +16, match +16, 2);
                    op += length + MUNCH_MINMATCH;
                    /* Both stages worked, load the next token. */
                    continue;
                }

                /* The second stage didn't work out, but the info is ready.
                 * Propel it right to the point of match copying. */
                goto _copy_match;
            }

            /* decode literal length */
            if (length == MUNCH_RUN_MASK) {
                size_t const addl = read_variable_length(&ip, iend-MUNCH_RUN_MASK, 1);
                if (addl == rvl_error) { goto _output_error; }
                length += addl;
                if (unlikely((uptrval)(op)+length<(uptrval)(op))) { goto _output_error; } /* overflow detection */
                if (unlikely((uptrval)(ip)+length<(uptrval)(ip))) { goto _output_error; } /* overflow detection */
            }

#if MUNCH_LZ4_FAST_DEC_LOOP
        safe_literal_copy:
#endif
            /* copy literals */
            cpy = op+length;

            MUNCH_LZ4_STATIC_ASSERT(MUNCH_MFLIMIT >= MUNCH_WILDCOPYLENGTH);
            if ((cpy>oend-MUNCH_MFLIMIT) || (ip+length>iend-(2+1+MUNCH_LASTLITERALS))) {
                /* We've either hit the input parsing restriction or the output parsing restriction.
                 * In the normal scenario, decoding a full block, it must be the last sequence,
                 * otherwise it's an error (invalid input or dimensions).
                 * In partialDecoding scenario, it's necessary to ensure there is no buffer overflow.
                 */
                if (partialDecoding) {
                    /* Since we are partial decoding we may be in this block because of the output parsing
                     * restriction, which is not valid since the output buffer is allowed to be undersized.
                     */
                    MUNCH_DEBUGLOG(7, "partialDecoding: copying literals, close to input or output end")
                    MUNCH_DEBUGLOG(7, "partialDecoding: literal length = %u", (unsigned)length);
                    MUNCH_DEBUGLOG(7, "partialDecoding: remaining space in dstBuffer : %i", (int)(oend - op));
                    MUNCH_DEBUGLOG(7, "partialDecoding: remaining space in srcBuffer : %i", (int)(iend - ip));
                    /* Finishing in the middle of a literals segment,
                     * due to lack of input.
                     */
                    if (ip+length > iend) {
                        length = (size_t)(iend-ip);
                        cpy = op + length;
                    }
                    /* Finishing in the middle of a literals segment,
                     * due to lack of output space.
                     */
                    if (cpy > oend) {
                        cpy = oend;
                        MUNCH_assert(op<=oend);
                        length = (size_t)(oend-op);
                    }
                } else {
                     /* We must be on the last sequence (or invalid) because of the parsing limitations
                      * so check that we exactly consume the input and don't overrun the output buffer.
                      */
                    if ((ip+length != iend) || (cpy > oend)) {
                        MUNCH_DEBUGLOG(5, "should have been last run of literals")
                        MUNCH_DEBUGLOG(5, "ip(%p) + length(%i) = %p != iend (%p)", ip, (int)length, ip+length, iend);
                        MUNCH_DEBUGLOG(5, "or cpy(%p) > (oend-MUNCH_MFLIMIT)(%p)", cpy, oend-MUNCH_MFLIMIT);
                        MUNCH_DEBUGLOG(5, "after writing %u bytes / %i bytes available", (unsigned)(op-(BYTE*)dst), outputSize);
                        goto _output_error;
                    }
                }
                MUNCH_LZ4_memmove(op, ip, length);  /* supports overlapping memory regions, for in-place decompression scenarios */
                ip += length;
                op += length;
                /* Necessarily EOF when !partialDecoding.
                 * When partialDecoding, it is EOF if we've either
                 * filled the output buffer or
                 * can't proceed with reading an offset for following match.
                 */
                if (!partialDecoding || (cpy == oend) || (ip >= (iend-2))) {
                    break;
                }
            } else {
                LZ4_wildCopy8(op, ip, cpy);   /* can overwrite up to 8 bytes beyond cpy */
                ip += length; op = cpy;
            }

            /* get offset */
            offset = LZ4_readLE16(ip); ip+=2;
            match = op - offset;

            /* get matchlength */
            length = token & MUNCH_ML_MASK;
            MUNCH_DEBUGLOG(7, "blockPos%6u: matchLength token = %u", (unsigned)(op-(BYTE*)dst), (unsigned)length);

    _copy_match:
            if (length == MUNCH_ML_MASK) {
                size_t const addl = read_variable_length(&ip, iend - MUNCH_LASTLITERALS + 1, 0);
                if (addl == rvl_error) { goto _output_error; }
                length += addl;
                if (unlikely((uptrval)(op)+length<(uptrval)op)) goto _output_error;   /* overflow detection */
            }
            length += MUNCH_MINMATCH;

#if MUNCH_LZ4_FAST_DEC_LOOP
        safe_match_copy:
#endif
            if ((checkOffset) && (unlikely(match + dictSize < lowPrefix))) goto _output_error;   /* Error : offset outside buffers */
            /* match starting within external dictionary */
            if ((dict==usingExtDict) && (match < lowPrefix)) {
                MUNCH_assert(dictEnd != NULL);
                if (unlikely(op+length > oend-MUNCH_LASTLITERALS)) {
                    if (partialDecoding) length = MUNCH_MIN(length, (size_t)(oend-op));
                    else goto _output_error;   /* doesn't respect parsing restriction */
                }

                if (length <= (size_t)(lowPrefix-match)) {
                    /* match fits entirely within external dictionary : just copy */
                    MUNCH_LZ4_memmove(op, dictEnd - (lowPrefix-match), length);
                    op += length;
                } else {
                    /* match stretches into both external dictionary and current block */
                    size_t const copySize = (size_t)(lowPrefix - match);
                    size_t const restSize = length - copySize;
                    MUNCH_LZ4_memcpy(op, dictEnd - copySize, copySize);
                    op += copySize;
                    if (restSize > (size_t)(op - lowPrefix)) {  /* overlap copy */
                        BYTE* const endOfMatch = op + restSize;
                        const BYTE* copyFrom = lowPrefix;
                        while (op < endOfMatch) *op++ = *copyFrom++;
                    } else {
                        MUNCH_LZ4_memcpy(op, lowPrefix, restSize);
                        op += restSize;
                }   }
                continue;
            }
            MUNCH_assert(match >= lowPrefix);

            /* copy match within block */
            cpy = op + length;

            /* partialDecoding : may end anywhere within the block */
            MUNCH_assert(op<=oend);
            if (partialDecoding && (cpy > oend-MUNCH_MATCH_SAFEGUARD_DISTANCE)) {
                size_t const mlen = MUNCH_MIN(length, (size_t)(oend-op));
                const BYTE* const matchEnd = match + mlen;
                BYTE* const copyEnd = op + mlen;
                if (matchEnd > op) {   /* overlap copy */
                    while (op < copyEnd) { *op++ = *match++; }
                } else {
                    MUNCH_LZ4_memcpy(op, match, mlen);
                }
                op = copyEnd;
                if (op == oend) { break; }
                continue;
            }

            if (unlikely(offset<8)) {
                LZ4_write32(op, 0);   /* silence msan warning when offset==0 */
                op[0] = match[0];
                op[1] = match[1];
                op[2] = match[2];
                op[3] = match[3];
                match += inc32table[offset];
                MUNCH_LZ4_memcpy(op+4, match, 4);
                match -= dec64table[offset];
            } else {
                MUNCH_LZ4_memcpy(op, match, 8);
                match += 8;
            }
            op += 8;

            if (unlikely(cpy > oend-MUNCH_MATCH_SAFEGUARD_DISTANCE)) {
                BYTE* const oCopyLimit = oend - (MUNCH_WILDCOPYLENGTH-1);
                if (cpy > oend-MUNCH_LASTLITERALS) { goto _output_error; } /* Error : last MUNCH_LASTLITERALS bytes must be literals (uncompressed) */
                if (op < oCopyLimit) {
                    LZ4_wildCopy8(op, match, oCopyLimit);
                    match += oCopyLimit - op;
                    op = oCopyLimit;
                }
                while (op < cpy) { *op++ = *match++; }
            } else {
                MUNCH_LZ4_memcpy(op, match, 8);
                if (length > 16) { LZ4_wildCopy8(op+8, match+8, cpy); }
            }
            op = cpy;   /* wildcopy correction */
        }

        /* end of decoding */
        MUNCH_DEBUGLOG(5, "decoded %i bytes", (int) (((char*)op)-dst));
        return (int) (((char*)op)-dst);     /* Nb of output bytes decoded */

        /* Overflow error detected */
    _output_error:
        return (int) (-(((const char*)ip)-src))-1;
    }
}


/*===== Instantiate the API decoding functions. =====*/

MUNCH_LZ4_FORCE_O2
static int munch_lz4_decompress_safe(const char* source, char* dest, int compressedSize, int maxDecompressedSize)
{
    return LZ4_decompress_generic(source, dest, compressedSize, maxDecompressedSize,
                                  decode_full_block, noDict,
                                  (BYTE*)dest, NULL, 0);
}

#undef MUNCH_LZ4_FORCE_INLINE
#undef MUNCH_LZ4_FORCE_O2
#undef MUNCH_LZ4_FAST_DEC_LOOP
#undef MUNCH_LZ4_memcpy
#undef MUNCH_LZ4_memmove
#undef MUNCH_MEM_INIT
#undef MUNCH_assert
#undef MUNCH_DEBUGLOG
#undef MUNCH_LZ4_STATIC_ASSERT
#undef MUNCH_MIN
#undef MUNCH_MINMATCH
#undef MUNCH_WILDCOPYLENGTH
#undef MUNCH_LASTLITERALS
#undef MUNCH_MFLIMIT
#undef MUNCH_MATCH_SAFEGUARD_DISTANCE
#undef MUNCH_FASTLOOP_SAFE_DISTANCE
#undef MUNCH_KB
#undef MUNCH_ML_BITS
#undef MUNCH_ML_MASK
#undef MUNCH_RUN_BITS
#undef MUNCH_RUN_MASK

#endif
