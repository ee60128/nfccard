package com.example.nfccard

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Bundle
import android.view.Gravity
import android.widget.TextView

class MainActivity : Activity(), NfcAdapter.ReaderCallback {

    private lateinit var out: TextView
    private var nfc: NfcAdapter? = null

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        out = TextView(this).apply {
            textSize = 20f
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
            text = "قرّب كارتك من ضهر الموبايل"
        }
        setContentView(out)
        nfc = NfcAdapter.getDefaultAdapter(this)
        if (nfc == null) out.text = "الموبايل مفيهوش NFC"
        else if (nfc?.isEnabled == false) out.text = "فعّل NFC من الإعدادات"
    }

    override fun onResume() {
        super.onResume()
        nfc?.enableReaderMode(
            this, this,
            NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null
        )
    }

    override fun onPause() {
        super.onPause()
        nfc?.disableReaderMode(this)
    }

    override fun onTagDiscovered(tag: Tag) {
        val result = try { readCard(tag) } catch (e: Exception) { "خطأ: ${e.message}" }
        runOnUiThread { out.text = result }
    }

    private fun readCard(tag: Tag): String {
        val iso = IsoDep.get(tag) ?: return "ده مش كارت ISO-DEP"
        iso.connect()
        iso.timeout = 5000
        try {
            // 1) SELECT PPSE
            val ppse = "2PAY.SYS.DDF01".toByteArray()
            val r1 = iso.transceive(apdu(0x00, 0xA4, 0x04, 0x00, ppse))
            val aids = mutableListOf<ByteArray>()
            collect(r1, 0x4F, aids)
            if (aids.isEmpty()) return "مفيش AID في الكارت"

            for (aid in aids) {
                // 2) SELECT AID
                val r2 = iso.transceive(apdu(0x00, 0xA4, 0x04, 0x00, aid))
                if (!ok(r2)) continue
                // 3) GET PROCESSING OPTIONS (بدون PDOL)
                iso.transceive(apdu(0x80, 0xA8, 0x00, 0x00, byteArrayOf(0x83.toByte(), 0x00)))

                var pan: String? = null
                var exp: String? = null
                // 4) READ RECORD لكل SFI/record
                for (sfi in 1..10) for (rec in 1..10) {
                    val r = iso.transceive(
                        byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), ((sfi shl 3) or 4).toByte(), 0x00)
                    )
                    if (!ok(r)) continue
                    val l = mutableListOf<ByteArray>()
                    collect(r, 0x5A, l)
                    if (l.isNotEmpty() && pan == null) pan = hex(l[0]).trimEnd('F')
                    val e = mutableListOf<ByteArray>()
                    collect(r, 0x5F24, e)
                    if (e.isNotEmpty() && exp == null) {
                        val h = hex(e[0]); exp = "${h.substring(2, 4)}/${h.substring(0, 2)}"
                    }
                    val t2 = mutableListOf<ByteArray>()
                    collect(r, 0x57, t2)
                    if (t2.isNotEmpty() && pan == null) {
                        val h = hex(t2[0]); pan = h.substringBefore('D')
                        if (exp == null && h.contains('D')) {
                            val d = h.substringAfter('D'); exp = "${d.substring(2, 4)}/${d.substring(0, 2)}"
                        }
                    }
                }
                if (pan != null) {
                    val spaced = pan.chunked(4).joinToString(" ")
                    return "رقم الكارت:\n$spaced\n\nالانتهاء: ${exp ?: "غير متاح"}"
                }
            }
            return "الكارت ما رجّعش بيانات (ممكن البنك مخفيها)"
        } finally {
            iso.close()
        }
    }

    private fun apdu(cla: Int, ins: Int, p1: Int, p2: Int, data: ByteArray) =
        byteArrayOf(cla.toByte(), ins.toByte(), p1.toByte(), p2.toByte(), data.size.toByte()) + data + byteArrayOf(0x00)

    private fun ok(r: ByteArray) =
        r.size >= 2 && r[r.size - 2] == 0x90.toByte() && r[r.size - 1] == 0x00.toByte()

    private fun hex(b: ByteArray) = b.joinToString("") { "%02X".format(it) }

    /** TLV parser متداخل: بيجمع قيم التاج المطلوب */
    private fun collect(data: ByteArray, wanted: Int, out: MutableList<ByteArray>) {
        parse(data, 0, data.size, wanted, out)
    }

    private fun parse(d: ByteArray, start: Int, end: Int, wanted: Int, out: MutableList<ByteArray>) {
        var i = start
        while (i < end) {
            var tag = d[i].toInt() and 0xFF
            val constructed = (tag and 0x20) != 0
            i++
            if ((tag and 0x1F) == 0x1F) {
                do { tag = (tag shl 8) or (d[i].toInt() and 0xFF); i++ } while ((d[i - 1].toInt() and 0x80) != 0)
            }
            if (i >= end) return
            var len = d[i].toInt() and 0xFF; i++
            if (len and 0x80 != 0) {
                val n = len and 0x7F; len = 0
                repeat(n) { len = (len shl 8) or (d[i].toInt() and 0xFF); i++ }
            }
            if (i + len > end) return
            if (tag == wanted) out.add(d.copyOfRange(i, i + len))
            else if (constructed) parse(d, i, i + len, wanted, out)
            i += len
        }
    }
}
