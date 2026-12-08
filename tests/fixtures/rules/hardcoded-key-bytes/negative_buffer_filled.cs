using System.Security.Cryptography;

namespace Example.Notes;

public sealed class NoteSealer
{
    public byte[] Seal(AesGcm aes, byte[] note)
    {
        var nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        var sealedNote = new byte[note.Length];
        var tag = new byte[16];
        aes.Encrypt(nonce, note, sealedNote, tag);
        return sealedNote;
    }
}
