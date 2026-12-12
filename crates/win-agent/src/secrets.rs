use anyhow::Result;
#[cfg(windows)]
fn dpapi(input: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let input = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // DPAPI borrows input and returns a LocalAlloc-owned buffer. User scope binds it
    // to the LocalSystem identity used for both enrollment and service execution.
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(bytes)
    }
}
pub fn seal(pem: String) -> Result<Vec<u8>> {
    #[cfg(windows)]
    {
        dpapi(pem.as_bytes(), true)
    }
    #[cfg(not(windows))]
    {
        Ok(pem.into_bytes())
    }
}
pub fn open(blob: Vec<u8>) -> Result<String> {
    #[cfg(windows)]
    let blob = dpapi(&blob, false)?;
    Ok(String::from_utf8(blob)?)
}
