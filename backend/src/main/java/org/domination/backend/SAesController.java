package org.domination.backend;

import org.domination.backend.SimpleAES;
import org.springframework.web.bind.annotation.*;

import java.util.Arrays;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/saes")
public class SAesController {

    // /encrypt?plain=0x6565&key=0x0100
    @GetMapping("/encrypt")
    public String encrypt(@RequestParam("plain") String plainHex, @RequestParam("key") String keyHex) {
        int plain = Integer.parseInt(plainHex.replace("0x",""), 16) & 0xFFFF;
        int key = Integer.parseInt(keyHex.replace("0x",""), 16) & 0xFFFF;
        int cipher = SimpleAES.encryptBlock(plain, key);
        return String.format("0x%04X", cipher);
    }

    @GetMapping("/decrypt")
    public String decrypt(@RequestParam("cipher") String cipherHex, @RequestParam("key") String keyHex) {
        int cipher = Integer.parseInt(cipherHex.replace("0x",""), 16) & 0xFFFF;
        int key = Integer.parseInt(keyHex.replace("0x",""), 16) & 0xFFFF;
        int plain = SimpleAES.decryptBlock(cipher, key);
        return String.format("0x%04X", plain);
    }

    @GetMapping("/encryptAscii")
    public String encryptAscii(@RequestParam("text") String text,
                               @RequestParam("key") String keyHex) {
        int key = Integer.parseInt(keyHex.replace("0x", ""), 16) & 0xFFFF;

        StringBuilder sb = new StringBuilder();
        // 以 2 字节为一组（不足补 0）
        for (int i = 0; i < text.length(); i += 2) {
            char c1 = text.charAt(i);
            char c2 = (i + 1 < text.length()) ? text.charAt(i + 1) : 0;
            int block = SimpleAES.asciiPairToBlock(c1, c2);
            int cipher = SimpleAES.encryptBlock(block, key);
            sb.append(String.format("0x%04X", cipher));
            if (i + 2 < text.length()) sb.append(",");
        }
        return sb.toString();
    }

    @GetMapping("/decryptAscii")
    public String decryptAscii(@RequestParam("ciphers") String cipherList,
                               @RequestParam("key") String keyHex) {
        int key = Integer.parseInt(keyHex.replace("0x", ""), 16) & 0xFFFF;
        String[] parts = cipherList.split(",");
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            int cipher = Integer.parseInt(part.replace("0x", ""), 16) & 0xFFFF;
            int plainBlock = SimpleAES.decryptBlock(cipher, key);
            char[] pair = SimpleAES.blockToAsciiPair(plainBlock);
            sb.append(pair[0]);
            if (pair[1] != 0) sb.append(pair[1]);
        }
        return sb.toString();
    }

    // CBC 加密：plainGroups 为以逗号分隔的 hex blocks，例如 plainGroups=0x4142,0x4344
    @PostMapping("/cbc/encrypt")
    public String encryptCbc(@RequestParam("plainGroups") String plainGroups,
                             @RequestParam("key") String keyHex,
                             @RequestParam("iv") String ivHex) {
        int key = Integer.parseInt(keyHex.replace("0x",""), 16) & 0xFFFF;
        int iv = Integer.parseInt(ivHex.replace("0x",""), 16) & 0xFFFF;
        int[] plains = Arrays.stream(plainGroups.split(","))
                .map(String::trim).mapToInt(s -> Integer.parseInt(s.replace("0x",""), 16))
                .toArray();
        int[] c = SimpleAES.encryptCBC(plains, key, iv);
        return Arrays.stream(c).mapToObj(x -> String.format("0x%04X", x)).collect(Collectors.joining(","));
    }

    @PostMapping("/cbc/decrypt")
    public String decryptCbc(@RequestParam("ciphers") String ciphers,
                             @RequestParam("key") String keyHex,
                             @RequestParam("iv") String ivHex) {
        int key = Integer.parseInt(keyHex.replace("0x",""), 16) & 0xFFFF;
        int iv = Integer.parseInt(ivHex.replace("0x",""), 16) & 0xFFFF;
        int[] cs = Arrays.stream(ciphers.split(","))
                .map(String::trim).mapToInt(s -> Integer.parseInt(s.replace("0x",""), 16))
                .toArray();
        int[] plains = SimpleAES.decryptCBC(cs, key, iv);
        return Arrays.stream(plains).mapToObj(x -> String.format("0x%04X", x)).collect(Collectors.joining(","));
    }

    // 双重加密接口
    @GetMapping("/double/encrypt")
    public String doubleEncrypt(@RequestParam("plain") String plainHex, @RequestParam("key32") String key32Hex) {
        int plain = Integer.parseInt(plainHex.replace("0x",""), 16) & 0xFFFF;
        long key32 = Long.parseLong(key32Hex.replace("0x",""), 16) & 0xFFFFFFFFL;
        int cipher = SimpleAES.encryptDouble(plain, (int)key32);
        return String.format("0x%04X", cipher);
    }

    // 中间相遇搜索 (示例; 注意: 2^16 耗时/内存)
    @GetMapping("/mitm/find")
    public String findMitm(@RequestParam("plain") String plainHex, @RequestParam("cipher") String cipherHex) {
        int plain = Integer.parseInt(plainHex.replace("0x",""), 16) & 0xFFFF;
        int cipher = Integer.parseInt(cipherHex.replace("0x",""), 16) & 0xFFFF;
        int res = SimpleAES.meetInTheMiddleFindKey(plain, cipher);
        if (res < 0) return "NOT FOUND";
        return String.format("K1=0x%04X K2=0x%04X", (res>>>16)&0xFFFF, res&0xFFFF);
    }
}
