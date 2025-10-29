package org.domination.backend;
import java.util.Arrays;

/**
 * 简化 AES (S-AES) 的实现（16-bit 分组，16-bit 密钥）
 * 说明：
 * - 以字节为单位实现（每个字节包含两个 4-bit nibble）
 * - S-box 使用教科书常见定义（参见附录 D）
 */
public class SimpleAES {

    // S-Box 与逆 S-Box（以 nibble 为单位）
    private static final int[] SBOX = {
            0x9,0x4,0xA,0xB,0xD,0x1,0x8,0x5,0x6,0x2,0x0,0x3,0xC,0xE,0xF,0x7
    };
    private static final int[] INV_SBOX = buildInvSbox();

    // Rcon 常量（教科书/示例实现中的常见取值）
    private static final int RCON1 = 0x80;
    private static final int RCON2 = 0x30;

    private static int[] buildInvSbox() {
        int[] inv = new int[16];
        for (int i = 0; i < SBOX.length; i++) inv[SBOX[i]] = i;
        return inv;
    }

    // --- 公共 API: 加/解密单分组（16-bit）
    public static int encryptBlock(int plain16, int key16) {
        int[] roundKeys = keyExpansion(key16);
        // initial AddRoundKey
        int state = plain16 ^ roundKeys[0];
        // round 1
        state = subNibbles(state, SBOX);
        state = shiftRows(state);
        state = mixColumns(state);
        state ^= roundKeys[1];
        // round 2 (final)
        state = subNibbles(state, SBOX);
        state = shiftRows(state);
        state ^= roundKeys[2];
        return state & 0xFFFF;
    }

    public static int decryptBlock(int cipher16, int key16) {
        int[] roundKeys = keyExpansion(key16);
        int state = cipher16 ^ roundKeys[2];
        state = shiftRowsInv(state);
        state = subNibbles(state, INV_SBOX);
        state ^= roundKeys[1];
        state = mixColumnsInv(state);
        state = shiftRowsInv(state);
        state = subNibbles(state, INV_SBOX);
        state ^= roundKeys[0];
        return state & 0xFFFF;
    }

    // --- CBC 模式（分组为 16-bit），padding 使用简单的 0 填充到偶数个分组（或由调用方负责）
    public static int[] encryptCBC(int[] plains, int key16, int iv16) {
        int[] keys = keyExpansion(key16);
        int prev = iv16 & 0xFFFF;
        int[] out = new int[plains.length];
        for (int i = 0; i < plains.length; i++) {
            int block = (plains[i] & 0xFFFF) ^ prev;
            int cipher = encryptBlock(block, key16);
            out[i] = cipher;
            prev = cipher;
        }
        return out;
    }
    public static int[] decryptCBC(int[] ciphers, int key16, int iv16) {
        int[] out = new int[ciphers.length];
        int prev = iv16 & 0xFFFF;
        for (int i = 0; i < ciphers.length; i++) {
            int decrypted = decryptBlock(ciphers[i], key16);
            out[i] = (decrypted ^ prev) & 0xFFFF;
            prev = ciphers[i];
        }
        return out;
    }

    // --- 双重 / 三重加密示例（simple），传入 key 扩展对
    public static int encryptDouble(int plain16, int key32) {
        // key32: 高 16 为 K1, 低 16 为 K2 (K1<<16 | K2)
        int k1 = (key32 >>> 16) & 0xFFFF;
        int k2 = key32 & 0xFFFF;
        return encryptBlock(encryptBlock(plain16, k1), k2);
    }
    public static int decryptDouble(int cipher16, int key32) {
        int k1 = (key32 >>> 16) & 0xFFFF;
        int k2 = key32 & 0xFFFF;
        return decryptBlock(decryptBlock(cipher16, k2), k1);
    }

    // --- 中间相遇 (meet-in-the-middle) 搜索示例：给定 (P,C) 搜索 K1,K2 使得 C = E_{K2}(E_{K1}(P))
    // 返回其中一个匹配 (k1<<16)|k2 或 -1 未找到（复杂度 2^16，实际需要内存/优化）
    public static int meetInTheMiddleFindKey(int plain16, int cipher16) {
        // 建立从中间值 -> k1 的映射（注意：2^16 内存可行但取决机器）
        java.util.HashMap<Integer,Integer> map = new java.util.HashMap<>(1<<16);
        for (int k1 = 0; k1 < (1<<16); k1++) {
            int mid = encryptBlock(plain16, k1);
            map.put(mid, k1);
        }
        for (int k2 = 0; k2 < (1<<16); k2++) {
            int mid = decryptBlock(cipher16, k2);
            Integer k1 = map.get(mid);
            if (k1 != null) {
                return ((k1 & 0xFFFF) << 16) | (k2 & 0xFFFF);
            }
        }
        return -1;
    }

    // --- Key expansion: 返回三个 16-bit round keys：roundKeys[0], [1], [2]
    public static int[] keyExpansion(int key16) {
        // 将 16bit 拆为两个字节 w0,w1 (8bit each)
        int w0 = (key16 >>> 8) & 0xFF;
        int w1 = key16 & 0xFF;
        int w2 = w0 ^ ( (subByte(rotNibble(w1)) ) ^ RCON1 );
        int w3 = w2 ^ w1;
        int w4 = w2 ^ ( (subByte(rotNibble(w3)) ) ^ RCON2 );
        int w5 = w4 ^ w3;
        int rk0 = ((w0 & 0xFF) << 8) | (w1 & 0xFF);
        int rk1 = ((w2 & 0xFF) << 8) | (w3 & 0xFF);
        int rk2 = ((w4 & 0xFF) << 8) | (w5 & 0xFF);
        return new int[]{rk0 & 0xFFFF, rk1 & 0xFFFF, rk2 & 0xFFFF};
    }

    // 旋转低/高 nibble：对一个字节做 4-bit 旋转，例如 0xAB -> 0xBA
    private static int rotNibble(int b) {
        int hi = (b >>> 4) & 0xF;
        int lo = b & 0xF;
        return ((lo << 4) | hi) & 0xFF;
    }
    // 对字节的两个 nibble 分别做 SBOX 替换
    private static int subByte(int b) {
        int hi = (b >>> 4) & 0xF;
        int lo = b & 0xF;
        int rhi = SBOX[hi];
        int rlo = SBOX[lo];
        return ((rhi << 4) | rlo) & 0xFF;
    }

    // 在 16-bit state 上对每个 nibble 进行 S 操作（4 个 nibble）
    private static int subNibbles(int state, int[] box) {
        int out = 0;
        for (int i = 0; i < 4; i++) {
            int shift = (3 - i) * 4;
            int nib = (state >>> shift) & 0xF;
            int val = box[nib] & 0xF;
            out |= (val << shift);
        }
        return out & 0xFFFF;
    }

    // ShiftRows：对 2×2 的 nibble 矩阵做第二行左移 1（nibble 层面）
    // 状态 nibble 布局假设为: [n0 n1 n2 n3] 对应 matrix:
    // [ n0  n1 ]
    // [ n2  n3 ]
    // ShiftRows: 第二行左移一位 -> [n0 n1][n3 n2] 序列需注意实现对应
    private static int shiftRows(int state) {
        int n0 = (state >>> 12) & 0xF;
        int n1 = (state >>> 8) & 0xF;
        int n2 = (state >>> 4) & 0xF;
        int n3 = state & 0xF;
        // new arrangement: n0 n1 n3 n2
        return ((n0<<12) | (n1<<8) | (n3<<4) | (n2)) & 0xFFFF;
    }
    private static int shiftRowsInv(int state) {
        int n0 = (state >>> 12) & 0xF;
        int n1 = (state >>> 8) & 0xF;
        int n2 = (state >>> 4) & 0xF;
        int n3 = state & 0xF;
        // inverse of above: original was n0 n1 n2 n3 -> after shift n0 n1 n3 n2
        // so to invert we put back n2/n3
        return ((n0<<12) | (n1<<8) | (n3<<4) | (n2)) & 0xFFFF;
    }

    // MixColumns: 使用 [[1,4],[4,1]] 在 GF(2^4) 上乘法
    private static int mixColumns(int state) {
        // 将 state 视作 matrix: [ a b ; c d ] where a,b,c,d 是 nibble
        int a = (state >>> 12) & 0xF;
        int b = (state >>> 8) & 0xF;
        int c = (state >>> 4) & 0xF;
        int d = state & 0xF;
        // 列运算：每列变换为 M * col，其中 M = [[1,4],[4,1]]
        int r0 = gf4_mul(1, a) ^ gf4_mul(4, c);
        int r1 = gf4_mul(1, b) ^ gf4_mul(4, d);
        int r2 = gf4_mul(4, a) ^ gf4_mul(1, c);
        int r3 = gf4_mul(4, b) ^ gf4_mul(1, d);
        return ((r0<<12) | (r1<<8) | (r2<<4) | (r3)) & 0xFFFF;
    }

    // 逆 MixColumns（因为矩阵自反可逆，预计算逆矩阵亦可）
    // 逆矩阵通常是 [[9,2],[2,9]] 在 GF(2^4)
    private static int mixColumnsInv(int state) {
        int a = (state >>> 12) & 0xF;
        int b = (state >>> 8) & 0xF;
        int c = (state >>> 4) & 0xF;
        int d = state & 0xF;
        int r0 = gf4_mul(9, a) ^ gf4_mul(2, c);
        int r1 = gf4_mul(9, b) ^ gf4_mul(2, d);
        int r2 = gf4_mul(2, a) ^ gf4_mul(9, c);
        int r3 = gf4_mul(2, b) ^ gf4_mul(9, d);
        return ((r0<<12) | (r1<<8) | (r2<<4) | (r3)) & 0xFFFF;
    }

    // GF(2^4) 乘法：多项式表示，以多项式 x^4 + x + 1 作为归约多项式 (0b1_0011 = 0x13)
    private static int gf4_mul(int a, int b) {
        int res = 0;
        int aa = a & 0xF;
        int bb = b & 0xF;
        while (bb > 0) {
            if ((bb & 1) != 0) res ^= aa;
            bb >>= 1;
            aa <<= 1;
            // 如果高位溢出 4 bit，做规约（多项式 x^4 + x + 1 => 0b10011 => 0x13）
            if ((aa & 0x10) != 0) {
                aa ^= 0x13;
            }
        }
        return res & 0xF;
    }

    // --- 工具：将 ASCII 两字节 (char) -> 16bit block，和反向转换
    public static int asciiPairToBlock(char c1, char c2) {
        int hi = (c1 & 0xFF);
        int lo = (c2 & 0xFF);
        return ((hi << 8) | lo) & 0xFFFF;
    }
    public static char[] blockToAsciiPair(int block) {
        char c1 = (char)((block >>> 8) & 0xFF);
        char c2 = (char)(block & 0xFF);
        return new char[]{c1, c2};
    }

}