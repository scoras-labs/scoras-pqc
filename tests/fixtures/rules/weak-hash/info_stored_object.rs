/// The name under which a chunk is kept: an identifier of the content.
pub fn chunk_id(body: &[u8]) -> String {
    hex::encode(Md5::digest(body))
}
