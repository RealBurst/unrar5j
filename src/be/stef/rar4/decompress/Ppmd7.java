/*
 * Ppmd7.java -- PPMd variant H decoder.
 *
 * Java port of Ppmd7.c (2010-03-12, Igor Pavlov, public domain), as
 * distributed with libarchive (libarchive/archive_ppmd7.c). That code is
 * based on PPMd var.H (2001) by Dmitry Shkarin, also public domain.
 *
 * This Java port is placed in the public domain as well.
 */
package be.stef.rar4.decompress;

import java.io.IOException;

/**
 * PPMd variant H model (decoder side) with the RAR flavour of the range decoder.
 *
 * <p>The model lives in one byte array; contexts, states and free-list nodes
 * are addressed by offsets inside it, exactly like the 64-bit build of the
 * original C code.</p>
 */
final class Ppmd7 {

    /** Source of the compressed bytes. */
    interface ByteIn {
        int read() throws IOException;
    }

    /* ---------------------------------------------------------------- */
    /* Range decoder (RAR variant)                                       */
    /* ---------------------------------------------------------------- */

    static final class RangeDecoder {
        private static final int TOP_VALUE = 1 << 24;

        private final ByteIn stream;
        int range;
        int code;
        int low;
        int bottom;

        RangeDecoder(ByteIn stream) {
            this.stream = stream;
        }

        boolean init() throws IOException {
            low = 0;
            bottom = 0;
            range = 0xFFFFFFFF;
            code = 0;
            for (int i = 0; i < 4; i++) code = (code << 8) | (stream.read() & 0xFF);
            if (code == 0xFFFFFFFF) return false;
            bottom = 0x8000;
            return true;
        }

        int getThreshold(int total) {
            range = Integer.divideUnsigned(range, total);
            return Integer.divideUnsigned(code - low, range);
        }

        private void normalize() throws IOException {
            while (true) {
                if (Integer.compareUnsigned(low ^ (low + range), TOP_VALUE) >= 0) {
                    if (Integer.compareUnsigned(range, bottom) >= 0) break;
                    range = (-low) & (bottom - 1);
                }
                code = (code << 8) | (stream.read() & 0xFF);
                range <<= 8;
                low <<= 8;
            }
        }

        void decode(int start, int size) throws IOException {
            low += start * range;
            range *= size;
            normalize();
        }

        int decodeBit(int size0) throws IOException {
            int value = getThreshold(BIN_SCALE);
            if (Integer.compareUnsigned(value, size0) < 0) {
                decode(0, size0);
                return 0;
            }
            decode(size0, BIN_SCALE - size0);
            return 1;
        }
    }

    /* ---------------------------------------------------------------- */
    /* Constants                                                         */
    /* ---------------------------------------------------------------- */

    private static final int INT_BITS = 7;
    private static final int PERIOD_BITS = 7;
    static final int BIN_SCALE = 1 << (INT_BITS + PERIOD_BITS);
    private static final int N1 = 4;
    private static final int N2 = 4;
    private static final int N3 = 4;
    private static final int N4 = (128 + 3 - 1 * N1 - 2 * N2 - 3 * N3) / 4;
    private static final int NUM_INDEXES = N1 + N2 + N3 + N4;
    private static final int MAX_ORDER = 64;
    private static final int MAX_FREQ = 124;
    private static final int UNIT_SIZE = 12;

    private static final int[] INIT_BIN_ESC = { 0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051 };
    private static final int[] EXP_ESCAPE = { 25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2 };

    /* ---------------------------------------------------------------- */
    /* Model state                                                       */
    /* ---------------------------------------------------------------- */

    private final byte[] base;
    private final int size;
    private final int alignOffset;

    private int minContext;
    private int maxContext;
    private int foundState;
    private int orderFall;
    int initEsc;
    private int prevSuccess;
    private int maxOrder;
    private int hiBitsFlag;
    private int runLength;
    private int initRL;
    private int glueCount;
    private int loUnit;
    private int hiUnit;
    private int text;
    private int unitsStart;

    private final int[] indx2Units = new int[NUM_INDEXES];
    private final int[] units2Indx = new int[128];
    private final int[] freeList = new int[NUM_INDEXES];
    private final int[] ns2Indx = new int[256];
    private final int[] ns2BSIndx = new int[256];
    private final int[] hb2Flag = new int[256];

    /* SEE contexts: 25 x 16, plus the dummy one at index DUMMY_SEE */
    private static final int DUMMY_SEE = 25 * 16;
    private final int[] seeSumm = new int[DUMMY_SEE + 1];
    private final int[] seeShift = new int[DUMMY_SEE + 1];
    private final int[] seeCount = new int[DUMMY_SEE + 1];

    private final int[][] binSumm = new int[128][64];

    /* Work arrays of decodeSymbol() */
    private final byte[] charMask = new byte[256];
    private final int[] ps = new int[256];
    private final int[] csPs = new int[MAX_ORDER];

    /**
     * Allocates the model memory.
     *
     * @param size memory size in bytes (at least 12)
     */
    Ppmd7(int size) {
        if (size < UNIT_SIZE) throw new IllegalArgumentException("PPMd memory too small");
        this.size = size;
        this.alignOffset = 4 - (size & 3);
        this.base = new byte[alignOffset + size + UNIT_SIZE];

        int k = 0;
        for (int i = 0; i < NUM_INDEXES; i++) {
            int step = i >= 12 ? 4 : (i >> 2) + 1;
            do {
                units2Indx[k++] = i;
            } while (--step != 0);
            indx2Units[i] = k;
        }

        ns2BSIndx[0] = 0 << 1;
        ns2BSIndx[1] = 1 << 1;
        for (int i = 2; i < 11; i++) ns2BSIndx[i] = 2 << 1;
        for (int i = 11; i < 256; i++) ns2BSIndx[i] = 3 << 1;

        int i;
        for (i = 0; i < 3; i++) ns2Indx[i] = i;
        for (int m = i, kk = 1; i < 256; i++) {
            ns2Indx[i] = m;
            if (--kk == 0) kk = (++m) - 2;
        }

        for (i = 0; i < 0x40; i++) hb2Flag[i] = 0;
        for (i = 0x40; i < 0x100; i++) hb2Flag[i] = 8;
    }

    int size() {
        return size;
    }

    /* ---------------------------------------------------------------- */
    /* Memory accessors (little endian)                                  */
    /* ---------------------------------------------------------------- */

    private int u8(int o) {
        return base[o] & 0xFF;
    }

    private void setU8(int o, int v) {
        base[o] = (byte) v;
    }

    private int u16(int o) {
        return (base[o] & 0xFF) | ((base[o + 1] & 0xFF) << 8);
    }

    private void setU16(int o, int v) {
        base[o] = (byte) v;
        base[o + 1] = (byte) (v >>> 8);
    }

    private int u32(int o) {
        return (base[o] & 0xFF) | ((base[o + 1] & 0xFF) << 8) | ((base[o + 2] & 0xFF) << 16) | ((base[o + 3] & 0xFF) << 24);
    }

    private void setU32(int o, int v) {
        base[o] = (byte) v;
        base[o + 1] = (byte) (v >>> 8);
        base[o + 2] = (byte) (v >>> 16);
        base[o + 3] = (byte) (v >>> 24);
    }

    /* Context: NumStats u16 @0, SummFreq u16 @2, Stats u32 @4, Suffix u32 @8 */
    private int numStats(int c) { return u16(c); }
    private void setNumStats(int c, int v) { setU16(c, v); }
    private int summFreq(int c) { return u16(c + 2); }
    private void setSummFreq(int c, int v) { setU16(c + 2, v); }
    private int stats(int c) { return u32(c + 4); }
    private void setStats(int c, int v) { setU32(c + 4, v); }
    private int suffix(int c) { return u32(c + 8); }
    private void setSuffix(int c, int v) { setU32(c + 8, v); }
    private static int oneState(int c) { return c + 2; }

    /* State: Symbol u8 @0, Freq u8 @1, Successor u32 @2 */
    private int symbol(int s) { return u8(s); }
    private void setSymbol(int s, int v) { setU8(s, v); }
    private int freq(int s) { return u8(s + 1); }
    private void setFreq(int s, int v) { setU8(s + 1, v); }
    private int successor(int s) { return u32(s + 2); }
    private void setSuccessor(int s, int v) { setU32(s + 2, v); }

    private void copyState(int dst, int src) {
        System.arraycopy(base, src, base, dst, 6);
    }

    private final byte[] tmpState = new byte[6];

    private void swapStates(int t1, int t2) {
        System.arraycopy(base, t1, tmpState, 0, 6);
        System.arraycopy(base, t2, base, t1, 6);
        System.arraycopy(tmpState, 0, base, t2, 6);
    }

    /* Node: Stamp u16 @0, NU u16 @2, Next u32 @4, Prev u32 @8 */
    private int nodeStamp(int n) { return u16(n); }
    private void setNodeStamp(int n, int v) { setU16(n, v); }
    private int nodeNU(int n) { return u16(n + 2); }
    private void setNodeNU(int n, int v) { setU16(n + 2, v); }
    private int nodeNext(int n) { return u32(n + 4); }
    private void setNodeNext(int n, int v) { setU32(n + 4, v); }
    private int nodePrev(int n) { return u32(n + 8); }
    private void setNodePrev(int n, int v) { setU32(n + 8, v); }

    private int i2u(int indx) { return indx2Units[indx]; }
    private int u2i(int nu) { return units2Indx[nu - 1]; }
    private static int u2b(int nu) { return nu * UNIT_SIZE; }

    /* ---------------------------------------------------------------- */
    /* Memory allocator                                                  */
    /* ---------------------------------------------------------------- */

    private void insertNode(int node, int indx) {
        setU32(node, freeList[indx]);
        freeList[indx] = node;
    }

    private int removeNode(int indx) {
        int node = freeList[indx];
        freeList[indx] = u32(node);
        return node;
    }

    private void splitBlock(int ptr, int oldIndx, int newIndx) {
        int nu = i2u(oldIndx) - i2u(newIndx);
        ptr += u2b(i2u(newIndx));
        int i = u2i(nu);
        if (i2u(i) != nu) {
            int k = i2u(--i);
            insertNode(ptr + u2b(k), nu - k - 1);
        }
        insertNode(ptr, i);
    }

    private void glueFreeBlocks() {
        int head = alignOffset + size;
        int n = head;

        glueCount = 255;

        /* create doubly-linked list of free blocks */
        for (int i = 0; i < NUM_INDEXES; i++) {
            int nu = i2u(i);
            int next = freeList[i];
            freeList[i] = 0;
            while (next != 0) {
                int node = next;
                setNodeNext(node, n);
                setNodePrev(n, next);
                n = next;
                next = u32(node);
                setNodeStamp(node, 0);
                setNodeNU(node, nu);
            }
        }
        setNodeStamp(head, 1);
        setNodeNext(head, n);
        setNodePrev(n, head);
        if (loUnit != hiUnit) setNodeStamp(loUnit, 1);

        /* Glue free blocks */
        while (n != head) {
            int node = n;
            int nu = nodeNU(node);
            for (;;) {
                int node2 = node + nu * UNIT_SIZE;
                nu += nodeNU(node2);
                if (nodeStamp(node2) != 0 || nu >= 0x10000) break;
                setNodeNext(nodePrev(node2), nodeNext(node2));
                setNodePrev(nodeNext(node2), nodePrev(node2));
                setNodeNU(node, nu);
            }
            n = nodeNext(node);
        }

        /* Fill lists of free blocks */
        for (n = nodeNext(head); n != head;) {
            int node = n;
            int next = nodeNext(node);
            int nu;
            for (nu = nodeNU(node); nu > 128; nu -= 128, node += 128 * UNIT_SIZE) insertNode(node, NUM_INDEXES - 1);
            int i = u2i(nu);
            if (i2u(i) != nu) {
                int k = i2u(--i);
                insertNode(node + k * UNIT_SIZE, nu - k - 1);
            }
            insertNode(node, i);
            n = next;
        }
    }

    /** @return offset of the allocated units, or 0 if out of memory */
    private int allocUnitsRare(int indx) {
        if (glueCount == 0) {
            glueFreeBlocks();
            if (freeList[indx] != 0) return removeNode(indx);
        }
        int i = indx;
        do {
            if (++i == NUM_INDEXES) {
                int numBytes = u2b(i2u(indx));
                glueCount--;
                if (unitsStart - text > numBytes) {
                    unitsStart -= numBytes;
                    return unitsStart;
                }
                return 0;
            }
        } while (freeList[i] == 0);
        int retVal = removeNode(i);
        splitBlock(retVal, i, indx);
        return retVal;
    }

    private int allocUnits(int indx) {
        if (freeList[indx] != 0) return removeNode(indx);
        int numBytes = u2b(i2u(indx));
        if (numBytes <= hiUnit - loUnit) {
            int retVal = loUnit;
            loUnit += numBytes;
            return retVal;
        }
        return allocUnitsRare(indx);
    }

    private int shrinkUnits(int oldPtr, int oldNU, int newNU) {
        int i0 = u2i(oldNU);
        int i1 = u2i(newNU);
        if (i0 == i1) return oldPtr;
        if (freeList[i1] != 0) {
            int ptr = removeNode(i1);
            System.arraycopy(base, oldPtr, base, ptr, newNU * UNIT_SIZE);
            insertNode(oldPtr, i0);
            return ptr;
        }
        splitBlock(oldPtr, i0, i1);
        return oldPtr;
    }

    /* ---------------------------------------------------------------- */
    /* Model                                                             */
    /* ---------------------------------------------------------------- */

    private void restartModel() {
        java.util.Arrays.fill(freeList, 0);
        text = alignOffset;
        hiUnit = text + size;
        loUnit = unitsStart = hiUnit - size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        glueCount = 0;

        orderFall = maxOrder;
        runLength = initRL = -((maxOrder < 12) ? maxOrder : 12) - 1;
        prevSuccess = 0;

        hiUnit -= UNIT_SIZE;
        minContext = maxContext = hiUnit;
        setSuffix(minContext, 0);
        setNumStats(minContext, 256);
        setSummFreq(minContext, 256 + 1);
        foundState = loUnit;
        loUnit += u2b(256 / 2);
        setStats(minContext, foundState);
        for (int i = 0; i < 256; i++) {
            int s = foundState + i * 6;
            setSymbol(s, i);
            setFreq(s, 1);
            setSuccessor(s, 0);
        }

        for (int i = 0; i < 128; i++) {
            for (int k = 0; k < 8; k++) {
                int val = (BIN_SCALE - INIT_BIN_ESC[k] / (i + 2)) & 0xFFFF;
                for (int m = 0; m < 64; m += 8) binSumm[i][k + m] = val;
            }
        }

        for (int i = 0; i < 25; i++) {
            for (int k = 0; k < 16; k++) {
                int idx = i * 16 + k;
                seeShift[idx] = PERIOD_BITS - 4;
                seeSumm[idx] = ((5 * i + 10) << seeShift[idx]) & 0xFFFF;
                seeCount[idx] = 4;
            }
        }
    }

    /** Resets the model with the given maximum order. */
    void init(int maxOrder) {
        this.maxOrder = maxOrder;
        restartModel();
        seeShift[DUMMY_SEE] = PERIOD_BITS;
        seeSumm[DUMMY_SEE] = 0;
        seeCount[DUMMY_SEE] = 64;
    }

    /** @return the new context offset, or 0 if out of memory */
    private int createSuccessors(boolean skip) {
        int c = minContext;
        int upBranch = successor(foundState);
        int numPs = 0;

        if (!skip) csPs[numPs++] = foundState;

        while (suffix(c) != 0) {
            int s;
            c = suffix(c);
            if (numStats(c) != 1) {
                for (s = stats(c); symbol(s) != symbol(foundState); s += 6) { }
            } else {
                s = oneState(c);
            }
            int succ = successor(s);
            if (succ != upBranch) {
                c = succ;
                if (numPs == 0) return c;
                break;
            }
            csPs[numPs++] = s;
        }

        int upSymbol = u8(upBranch);
        int upSuccessor = upBranch + 1;
        int upFreq;

        if (numStats(c) == 1) {
            upFreq = freq(oneState(c));
        } else {
            int s;
            for (s = stats(c); symbol(s) != upSymbol; s += 6) { }
            int cf = freq(s) - 1;
            int s0 = summFreq(c) - numStats(c) - cf;
            upFreq = 1 + ((2 * cf <= s0) ? (5 * cf > s0 ? 1 : 0) : ((2 * cf + 3 * s0 - 1) / (2 * s0)));
        }

        while (numPs != 0) {
            int c1;
            if (hiUnit != loUnit) {
                hiUnit -= UNIT_SIZE;
                c1 = hiUnit;
            } else if (freeList[0] != 0) {
                c1 = removeNode(0);
            } else {
                c1 = allocUnitsRare(0);
                if (c1 == 0) return 0;
            }
            setNumStats(c1, 1);
            int os = oneState(c1);
            setSymbol(os, upSymbol);
            setFreq(os, upFreq);
            setSuccessor(os, upSuccessor);
            setSuffix(c1, c);
            setSuccessor(csPs[--numPs], c1);
            c = c1;
        }
        return c;
    }

    private void updateModel() {
        int fSuccessor = successor(foundState);
        int c;

        if (freq(foundState) < MAX_FREQ / 4 && suffix(minContext) != 0) {
            c = suffix(minContext);
            if (numStats(c) == 1) {
                int s = oneState(c);
                if (freq(s) < 32) setFreq(s, freq(s) + 1);
            } else {
                int s = stats(c);
                if (symbol(s) != symbol(foundState)) {
                    do {
                        s += 6;
                    } while (symbol(s) != symbol(foundState));
                    if (freq(s) >= freq(s - 6)) {
                        swapStates(s, s - 6);
                        s -= 6;
                    }
                }
                if (freq(s) < MAX_FREQ - 9) {
                    setFreq(s, freq(s) + 2);
                    setSummFreq(c, summFreq(c) + 2);
                }
            }
        }

        if (orderFall == 0) {
            minContext = maxContext = createSuccessors(true);
            if (minContext == 0) {
                restartModel();
                return;
            }
            setSuccessor(foundState, minContext);
            return;
        }

        setU8(text++, symbol(foundState));
        int successor = text;
        if (text >= unitsStart) {
            restartModel();
            return;
        }

        if (fSuccessor != 0) {
            if (Integer.compareUnsigned(fSuccessor, successor) <= 0) {
                int cs = createSuccessors(false);
                if (cs == 0) {
                    restartModel();
                    return;
                }
                fSuccessor = cs;
            }
            if (--orderFall == 0) {
                successor = fSuccessor;
                if (maxContext != minContext) text--;
            }
        } else {
            setSuccessor(foundState, successor);
            fSuccessor = minContext;
        }

        int ns = numStats(minContext);
        int s0 = summFreq(minContext) - ns - (freq(foundState) - 1);

        for (c = maxContext; c != minContext; c = suffix(c)) {
            int ns1 = numStats(c);
            if (ns1 != 1) {
                if ((ns1 & 1) == 0) {
                    /* Expand for one UNIT */
                    int oldNU = ns1 >>> 1;
                    int i = u2i(oldNU);
                    if (i != u2i(oldNU + 1)) {
                        int ptr = allocUnits(i + 1);
                        if (ptr == 0) {
                            restartModel();
                            return;
                        }
                        int oldPtr = stats(c);
                        System.arraycopy(base, oldPtr, base, ptr, oldNU * UNIT_SIZE);
                        insertNode(oldPtr, i);
                        setStats(c, ptr);
                    }
                }
                int sf = summFreq(c);
                sf = sf + (2 * ns1 < ns ? 1 : 0) + 2 * ((4 * ns1 <= ns ? 1 : 0) & (sf <= 8 * ns1 ? 1 : 0));
                setSummFreq(c, sf);
            } else {
                int s = allocUnits(0);
                if (s == 0) {
                    restartModel();
                    return;
                }
                copyState(s, oneState(c));
                setStats(c, s);
                if (freq(s) < MAX_FREQ / 4 - 1) setFreq(s, freq(s) << 1);
                else setFreq(s, MAX_FREQ - 4);
                setSummFreq(c, freq(s) + initEsc + (ns > 3 ? 1 : 0));
            }
            long cf = 2L * freq(foundState) * (summFreq(c) + 6);
            long sf = (long) s0 + summFreq(c);
            if (cf < 6 * sf) {
                cf = 1 + (cf > sf ? 1 : 0) + (cf >= 4 * sf ? 1 : 0);
                setSummFreq(c, summFreq(c) + 3);
            } else {
                cf = 4 + (cf >= 9 * sf ? 1 : 0) + (cf >= 12 * sf ? 1 : 0) + (cf >= 15 * sf ? 1 : 0);
                setSummFreq(c, summFreq(c) + (int) cf);
            }
            int s = stats(c) + ns1 * 6;
            setSuccessor(s, successor);
            setSymbol(s, symbol(foundState));
            setFreq(s, (int) cf);
            setNumStats(c, ns1 + 1);
        }
        maxContext = minContext = fSuccessor;
    }

    private void rescale() {
        int stats = stats(minContext);
        int s = foundState;
        {
            System.arraycopy(base, s, tmpState, 0, 6);
            for (; s != stats; s -= 6) copyState(s, s - 6);
            System.arraycopy(tmpState, 0, base, s, 6);
        }
        int escFreq = summFreq(minContext) - freq(s);
        setFreq(s, freq(s) + 4);
        int adder = orderFall != 0 ? 1 : 0;
        setFreq(s, (freq(s) + adder) >>> 1);
        int sumFreq = freq(s);

        int i = numStats(minContext) - 1;
        do {
            s += 6;
            escFreq -= freq(s);
            setFreq(s, (freq(s) + adder) >>> 1);
            sumFreq += freq(s);
            if (freq(s) > freq(s - 6)) {
                int s1 = s;
                byte[] tmp = new byte[6];
                System.arraycopy(base, s1, tmp, 0, 6);
                int tmpFreq = tmp[1] & 0xFF;
                do {
                    copyState(s1, s1 - 6);
                    s1 -= 6;
                } while (s1 != stats && tmpFreq > freq(s1 - 6));
                System.arraycopy(tmp, 0, base, s1, 6);
            }
        } while (--i != 0);

        if (freq(s) == 0) {
            int numStatsOld = numStats(minContext);
            i = 0;
            do {
                i++;
                s -= 6;
            } while (freq(s) == 0);
            escFreq += i;
            setNumStats(minContext, numStats(minContext) - i);
            if (numStats(minContext) == 1) {
                int tmpSymbol = symbol(stats);
                int tmpFreq = freq(stats);
                int tmpSucc = successor(stats);
                do {
                    tmpFreq = tmpFreq - (tmpFreq >>> 1);
                    escFreq >>>= 1;
                } while (escFreq > 1);
                insertNode(stats, u2i((numStatsOld + 1) >>> 1));
                foundState = oneState(minContext);
                setSymbol(foundState, tmpSymbol);
                setFreq(foundState, tmpFreq);
                setSuccessor(foundState, tmpSucc);
                return;
            }
            int n0 = (numStatsOld + 1) >>> 1;
            int n1 = (numStats(minContext) + 1) >>> 1;
            if (n0 != n1) setStats(minContext, shrinkUnits(stats, n0, n1));
        }
        setSummFreq(minContext, sumFreq + escFreq - (escFreq >>> 1));
        foundState = stats(minContext);
    }

    /** @return index of the SEE context; the escape frequency is stored in escFreqOut */
    private int escFreqOut;

    private int makeEscFreq(int numMasked) {
        int see;
        int ns = numStats(minContext);
        int nonMasked = ns - numMasked;
        if (ns != 256) {
            see = ns2Indx[nonMasked - 1] * 16 + (Integer.compareUnsigned(nonMasked, numStats(suffix(minContext)) - ns) < 0 ? 1 : 0) + 2 * (summFreq(minContext) < 11 * ns ? 1 : 0) + 4 * (numMasked > nonMasked ? 1 : 0) + hiBitsFlag;
            int r = seeSumm[see] >>> seeShift[see];
            seeSumm[see] = (seeSumm[see] - r) & 0xFFFF;
            escFreqOut = r + (r == 0 ? 1 : 0);
        } else {
            see = DUMMY_SEE;
            escFreqOut = 1;
        }
        return see;
    }

    private void nextContext() {
        int c = successor(foundState);
        if (orderFall == 0 && c > text) minContext = maxContext = c;
        else updateModel();
    }

    private void update1() {
        int s = foundState;
        setFreq(s, freq(s) + 4);
        setSummFreq(minContext, summFreq(minContext) + 4);
        if (freq(s) > freq(s - 6)) {
            swapStates(s, s - 6);
            foundState = s -= 6;
            if (freq(s) > MAX_FREQ) rescale();
        }
        nextContext();
    }

    private void update1_0() {
        prevSuccess = (2 * freq(foundState) > summFreq(minContext)) ? 1 : 0;
        runLength += prevSuccess;
        setSummFreq(minContext, summFreq(minContext) + 4);
        setFreq(foundState, freq(foundState) + 4);
        if (freq(foundState) > MAX_FREQ) rescale();
        nextContext();
    }

    private void updateBin() {
        setFreq(foundState, freq(foundState) + (freq(foundState) < 128 ? 1 : 0));
        prevSuccess = 1;
        runLength++;
        nextContext();
    }

    private void update2() {
        setSummFreq(minContext, summFreq(minContext) + 4);
        setFreq(foundState, freq(foundState) + 4);
        if (freq(foundState) > MAX_FREQ) rescale();
        runLength = initRL;
        updateModel();
    }

    private void seeUpdate(int see) {
        if (seeShift[see] < PERIOD_BITS && --seeCount[see] == 0) {
            seeSumm[see] = (seeSumm[see] << 1) & 0xFFFF;
            seeCount[see] = (3 << seeShift[see]++) & 0xFF;
        }
    }

    /**
     * Decodes one symbol.
     *
     * @return the symbol (0..255), -1 at the end marker, -2 on corrupted data
     */
    int decodeSymbol(RangeDecoder rc) throws IOException {
        if (numStats(minContext) != 1) {
            int s = stats(minContext);
            int count = rc.getThreshold(summFreq(minContext));
            int hiCnt = freq(s);
            if (Integer.compareUnsigned(count, hiCnt) < 0) {
                rc.decode(0, freq(s));
                foundState = s;
                int sym = symbol(s);
                update1_0();
                return sym;
            }
            prevSuccess = 0;
            int i = numStats(minContext) - 1;
            do {
                s += 6;
                hiCnt += freq(s);
                if (Integer.compareUnsigned(hiCnt, count) > 0) {
                    rc.decode(hiCnt - freq(s), freq(s));
                    foundState = s;
                    int sym = symbol(s);
                    update1();
                    return sym;
                }
            } while (--i != 0);
            if (Integer.compareUnsigned(count, summFreq(minContext)) >= 0) return -2;
            hiBitsFlag = hb2Flag[symbol(foundState)];
            rc.decode(hiCnt, summFreq(minContext) - hiCnt);
            java.util.Arrays.fill(charMask, (byte) -1);
            charMask[symbol(s)] = 0;
            i = numStats(minContext) - 1;
            do {
                s -= 6;
                charMask[symbol(s)] = 0;
            } while (--i != 0);
        } else {
            int os = oneState(minContext);
            int row = freq(os) - 1;
            hiBitsFlag = hb2Flag[symbol(foundState)];
            int col = prevSuccess + ns2BSIndx[numStats(suffix(minContext)) - 1] + hiBitsFlag + 2 * hb2Flag[symbol(os)] + ((runLength >> 26) & 0x20);
            int prob = binSumm[row][col];
            if (rc.decodeBit(prob) == 0) {
                binSumm[row][col] = (prob + (1 << INT_BITS) - getMean(prob)) & 0xFFFF;
                foundState = os;
                int sym = symbol(os);
                updateBin();
                return sym;
            }
            prob = (prob - getMean(prob)) & 0xFFFF;
            binSumm[row][col] = prob;
            initEsc = EXP_ESCAPE[Math.min(prob >>> 10, EXP_ESCAPE.length - 1)];
            java.util.Arrays.fill(charMask, (byte) -1);
            charMask[symbol(os)] = 0;
            prevSuccess = 0;
        }

        for (;;) {
            int numMasked = numStats(minContext);
            do {
                orderFall++;
                if (suffix(minContext) == 0) return -1;
                minContext = suffix(minContext);
            } while (numStats(minContext) == numMasked);

            int hiCnt = 0;
            int s = stats(minContext);
            int i = 0;
            int num = numStats(minContext) - numMasked;
            do {
                int k = charMask[symbol(s)];
                hiCnt += freq(s) & k;
                ps[i] = s;
                s += 6;
                i -= k;
            } while (i != num);

            int see = makeEscFreq(numMasked);
            int freqSum = escFreqOut + hiCnt;
            int count = rc.getThreshold(freqSum);

            if (Integer.compareUnsigned(count, hiCnt) < 0) {
                int pps = 0;
                hiCnt = 0;
                while (Integer.compareUnsigned(hiCnt += freq(ps[pps]), count) <= 0) pps++;
                s = ps[pps];
                rc.decode(hiCnt - freq(s), freq(s));
                seeUpdate(see);
                foundState = s;
                int sym = symbol(s);
                update2();
                return sym;
            }
            if (Integer.compareUnsigned(count, freqSum) >= 0) return -2;
            rc.decode(hiCnt, freqSum - hiCnt);
            seeSumm[see] = (seeSumm[see] + freqSum) & 0xFFFF;
            do {
                charMask[symbol(ps[--i])] = 0;
            } while (i != 0);
        }
    }

    private static int getMean(int summ) {
        return (summ + (1 << (PERIOD_BITS - 2))) >>> PERIOD_BITS;
    }
}
