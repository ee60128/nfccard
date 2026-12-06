package com.example.nfccard

import android.app.Activity
import android.nfc.FormatException
import android.nfc.NdefMessage
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.*
import android.os.Bundle
import android.view.Gravity
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity(), NfcAdapter.ReaderCallback {

    private lateinit var out: TextView
    private var nfc: NfcAdapter? = null

    // مفاتيح Mifare الافتراضية الشائعة (معروفة وعلنية، مش اختراق)
    private val knownKeys = listOf(
        "FFFFFFFFFFFF", "A0A1A2A3A4A5", "D3F7D3F7D3F7",
        "000000000000", "B0B1B2B3B4B5", "4D3A99C351DD",
        "1A982C7E459A", "AABBCCDDEEFF", "714C5C886E97"
    ).map { s -> ByteArray(6) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() } }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        out = TextView(this).apply {
            textSize = 15f
            gravity = Gravity.START
            setPadding(32, 48, 32, 48)
            text = "قرّب أي تاج أو كارت من ضهر الموبايل"
        }
        setContentView(ScrollView(this).apply { addView(out) })
        nfc = NfcAdapter.getDefaultAdapter(this)
        if (nfc == null) out.text = "الموبايل مفيهوش NFC"
        else if (nfc?.isEnabled == false) out.text = "فعّل NFC من الإعدادات"
    }

    override fun onResume() {
        super.onResume()
        nfc?.enableReaderMode(
            this, this,
            NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_NFC_F or NfcAdapter.FLAG_READER_NFC_V or
                NfcAdapter.FLAG_READER_NFC_BARCODE or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
            null
        )
    }

    override fun onPause() {
        super.onPause()
        nfc?.disableReaderMode(this)
    }

    override fun onTagDiscovered(tag: Tag) {
        val sb = StringBuilder()
        try {
            dumpTag(tag, sb)
        } catch (e: Exception) {
            sb.append("\nخطأ: ${e.message}")
        }
        runOnUiThread { out.text = sb.toString() }
    }

    private fun hex(b: ByteArray) = b.joinToString(" ") { "%02X".format(it) }
    private fun hexNoSpace(b: ByteArray) = b.joinToString("") { "%02X".format(it) }

    private fun dumpTag(tag: Tag, sb: StringBuilder) {
        sb.append("UID: ${hex(tag.id)}\n")
        sb.append("التكنولوجيا: ${tag.techList.joinToString(", ") { it.substringAfterLast('.') }}\n")
        sb.append("---------------------------\n")

        // 1) حاول NDEF أولًا (تاجات عادية: NTAG, Ultralight, أكواد روابط..)
        val ndef = Ndef.get(tag)
        if (ndef != null) {
            try {
                ndef.connect()
                sb.append("نوع NDEF: ${ndef.type}\n")
                sb.append("الحجم: ${ndef.maxSize} بايت\n")
                val msg: NdefMessage? = ndef.cachedNdefMessage ?: ndef.ndefMessage
                if (msg != null) {
                    for (r in msg.records) {
                        sb.append("  سجل: ${r.tnf}/${String(r.type)} -> ${tryText(r.payload)}\n")
                    }
                } else sb.append("  لا توجد رسالة NDEF\n")
                ndef.close()
            } catch (e: Exception) { sb.append("NDEF: فشلت القراءة (${e.message})\n") }
        }

        // 2) Mifare Ultralight / NTAG (صفحات 4 بايت)
        val ultra = MifareUltralight.get(tag)
        if (ultra != null) {
            try {
                ultra.connect()
                sb.append("\nMifare Ultralight / NTAG - الصفحات:\n")
                for (p in 0 until 16) {
                    try {
                        val pages = ultra.readPages(p)
                        sb.append("  ص$p: ${hex(pages)}\n")
                    } catch (e: Exception) { break }
                }
                ultra.close()
            } catch (e: Exception) { sb.append("Ultralight: فشلت القراءة\n") }
        }

        // 3) Mifare Classic (معظم كروت العدادات والدخول والمواصلات)
        val classic = MifareClassic.get(tag)
        if (classic != null) {
            try {
                classic.connect()
                sb.append("\nMifare Classic - الحجم: ${classic.size} بايت, القطاعات: ${classic.sectorCount}\n")
                var opened = 0
                for (sector in 0 until classic.sectorCount) {
                    var authed = false
                    for (key in knownKeys) {
                        if (classic.authenticateSectorWithKeyA(sector, key) ||
                            classic.authenticateSectorWithKeyB(sector, key)) {
                            authed = true; opened++
                            break
                        }
                    }
                    if (!authed) {
                        sb.append("  قطاع $sector: مقفول (المفتاح مش من المفاتيح الشائعة)\n")
                        continue
                    }
                    val first = classic.sectorToBlock(sector)
                    val blocks = classic.getBlockCountInSector(sector)
                    for (i in 0 until blocks) {
                        val block = classic.readBlock(first + i)
                        sb.append("  قطاع $sector بلوك ${first + i}: ${hex(block)}\n")
                    }
                }
                sb.append("تم فتح $opened من ${classic.sectorCount} قطاع بالمفاتيح الشائعة\n")
                classic.close()
            } catch (e: Exception) { sb.append("Mifare Classic: فشلت القراءة (${e.message})\n") }
        }

        // 4) ISO-DEP (كروت EMV بنكية، أو هوية، أو كروت خاصة زي بعض عدادات الكهرباء)
        val iso = IsoDep.get(tag)
        if (iso != null && ndef == null && classic == null && ultra == null) {
            try {
                iso.connect()
                iso.timeout = 3000
                val ats = iso.historicalBytes ?: iso.hiLayerResponse
                if (ats != null) sb.append("\nISO-DEP ATS/Historical: ${hex(ats)}\n")

                // أ) SELECT بدون اسم تطبيق (MF - أول ملف افتراضي)
                sb.append("\n-- محاولة SELECT MF (بدون AID) --\n")
                try {
                    val r = iso.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x00))
                    sb.append("الرد: ${hex(r)}\n")
                } catch (e: Exception) { sb.append("فشل: ${e.message}\n") }

                // ب) PPSE قياسي EMV، لو اتقبل فده كارت بنكي فعلاً
                sb.append("\n-- محاولة SELECT PPSE (EMV) --\n")
                try {
                    val ppse = "2PAY.SYS.DDF01".toByteArray()
                    val r = iso.transceive(
                        byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, ppse.size.toByte()) + ppse + byteArrayOf(0x00)
                    )
                    sb.append("الرد: ${hex(r)}\n")
                    if (r.size >= 2 && r[r.size - 2] == 0x90.toByte() && r[r.size - 1] == 0x00.toByte()) {
                        sb.append("نجح! ده فعلاً كارت EMV بنكي.\n")
                    }
                } catch (e: Exception) { sb.append("فشل: ${e.message}\n") }

                // ج) محاولة قراءة ملفات EF عامة بأرقام شائعة (SFI 1..5)، من غير auth
                sb.append("\n-- محاولة READ RECORD على SFI عامة (1-5) --\n")
                var anyRead = false
                for (sfi in 1..5) {
                    for (rec in 1..4) {
                        try {
                            val p2 = ((sfi shl 3) or 4)
                            val r = iso.transceive(
                                byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), p2.toByte(), 0x00)
                            )
                            if (r.size >= 2 && r[r.size - 2] == 0x90.toByte() && r[r.size - 1] == 0x00.toByte()) {
                                sb.append("SFI $sfi سجل $rec: ${hex(r)}\n")
                                anyRead = true
                            }
                        } catch (e: Exception) { /* تجاهل */ }
                    }
                }
                if (!anyRead) sb.append("لا يوجد ملف قابل للقراءة من غير مصادقة\n")

                sb.append("\nملحوظة: لو كل المحاولات فشلت، الكارت محتاج AID خاص بالشركة المصنّعة مش معروف للعامة\n")
                iso.close()
            } catch (e: Exception) { sb.append("ISO-DEP: فشلت القراءة (${e.message})\n") }
        }

        if (ndef == null && ultra == null && classic == null && iso == null) {
            sb.append("\nنوع التاج ده مش مدعوم بالكود الحالي\n")
        }
    }

    private fun tryText(payload: ByteArray): String {
        return try {
            val langLen = payload[0].toInt() and 0x3F
            String(payload, 1 + langLen, payload.size - 1 - langLen, Charsets.UTF_8)
        } catch (e: Exception) {
            hex(payload)
        }
    }
}
