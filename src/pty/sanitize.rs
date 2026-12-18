//! PTY 原始字节流清洗：剔除 ANSI/VT 控制序列、处理回车覆盖并按 UTF-8 字节边界截断。

/// 清洗 PTY 输出中的 ANSI CSI/OSC/DCS 控制码与杂散控制字符，保留干净文本供模型消费。
pub fn strip_ansi_and_control(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut cleaned = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            0x1B => {
                // ESC 开头：按 CSI / OSC / DCS / 双字节序列跳过
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'[' => {
                        // CSI: ESC [ 参数字节(0x30-0x3F) 中间字节(0x20-0x2F) 终止字节(0x40-0x7E)
                        i += 1;
                        while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                            i += 1;
                        }
                        if i < bytes.len() {
                            i += 1;
                        }
                    }
                    b']' => {
                        // OSC: ESC ] ... (BEL | ESC \)
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    b'P' | b'X' | b'^' | b'_' => {
                        // DCS / SOS / PM / APC: 以 ST (ESC \) 结尾
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    b'(' | b')' | b'*' | b'+' => {
                        // 字符集切换序列（如 ESC ( B）
                        i = (i + 2).min(bytes.len());
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            // 保留换行、回车（后续统一规整）与制表符，剔除 NUL / BEL / BS 等不可见控制符
            b'\n' | b'\r' | b'\t' => {
                cleaned.push(bytes[i]);
                i += 1;
            }
            0x00..=0x1F | 0x7F => {
                i += 1;
            }
            _ => {
                cleaned.push(bytes[i]);
                i += 1;
            }
        }
    }

    let text = String::from_utf8_lossy(&cleaned);
    normalize_carriage_returns(&text)
}

/// 统一 `\r\n` 为 `\n`，并将进度条类的裸 `\r` 折叠为该行最后一次覆盖内容。
fn normalize_carriage_returns(text: &str) -> String {
    let lf = text.replace("\r\n", "\n");
    let mut lines = Vec::new();
    for raw_line in lf.split('\n') {
        if raw_line.contains('\r') {
            let final_seg = raw_line
                .rsplit('\r')
                .find(|seg| !seg.is_empty())
                .unwrap_or("");
            lines.push(final_seg);
        } else {
            lines.push(raw_line);
        }
    }
    lines.join("\n")
}

/// 按 UTF-8 字符边界截断输出，超限时附带截断提示。
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }

    let omitted = input.len() - max_bytes;
    let marker = format!("\n...[output truncated: omitted {omitted} bytes]");
    let keep = max_bytes.saturating_sub(marker.len());

    let mut cut = keep.min(input.len());
    while cut > 0 && !input.is_char_boundary(cut) {
        cut -= 1;
    }

    let mut out = String::with_capacity(cut + marker.len());
    out.push_str(&input[..cut]);
    out.push_str(&marker);
    (out, true)
}
