use std::env; // Import environment utilities for working with paths
use windows::core::PCWSTR; // Import the type for Windows wide-string pointers
use windows::Win32::Security::*; // Import Windows security-related types and functions
use windows::Win32::Foundation::*; // Import basic Windows foundation types
use windows::Win32::Foundation::LocalFree; // Import the function to free memory allocated by the OS
use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT}; // Import security info query tools

fn is_folder_low_integrity() -> bool {
    // Attempt to get the current working directory; return false if the path cannot be retrieved
    let Ok(current_directory) = env::current_dir() else { return false }; 
    // Convert the path into a null-terminated UTF-16 vector so the Windows API can read it
    let path_as_wide_string: Vec<u16> = current_directory.to_string_lossy().encode_utf16().chain(Some(0)).collect(); 

    unsafe { // Enter an unsafe block to interact directly with raw pointers and Win32 C++ APIs
        // Create a null pointer that will later point to the System Access Control List (SACL)
        let mut pointer_to_sacl = std::ptr::null_mut(); 
        // Initialize an empty Security Descriptor structure to hold the folder's security data
        let mut security_descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR::default(); 

        // Query the OS for the "Mandatory Label" (which contains integrity level) of the directory
        let api_call_result = GetNamedSecurityInfoW(
            PCWSTR(path_as_wide_string.as_ptr()), // The memory address of our wide-string path
            SE_FILE_OBJECT,                      // Tells the API we are looking at a file or folder
            LABEL_SECURITY_INFORMATION,          // Specifically requests the Mandatory Label/Integrity info
            None,                                // We don't need the Owner information
            None,                                // We don't need the Group information
            None,                                // We don't need the Discretionary ACL (DACL)
            Some(&mut pointer_to_sacl),          // The API fills this with the pointer to the SACL
            &mut security_descriptor,            // The API fills this with the overall security descriptor
        ); // End of the API call

        // Check if the API call failed or if the resulting SACL pointer is still null
        if api_call_result.is_err() || pointer_to_sacl.is_null() {
            return false; // Return false if we couldn't retrieve the security information
        }

        // Create a null pointer to eventually hold an Access Control Entry (ACE)
        let mut pointer_to_ace = std::ptr::null_mut(); 
        // Retrieve the first entry (index 0) from the SACL, which holds the integrity label
        if GetAce(pointer_to_sacl, 0, &mut pointer_to_ace).is_ok() {
            // Cast the raw ACE pointer into a structured "System Mandatory Label" reference
            let mandatory_label_ace = &*(pointer_to_ace as *const SYSTEM_MANDATORY_LABEL_ACE);
            // Extract the Security Identifier (SID) starting address from the ACE structure
            let security_identifier = PSID(&mandatory_label_ace.SidStart as *const _ as _);
            
            // Get the total number of sub-authorities (segments) within the SID
            let sub_authority_count = *GetSidSubAuthorityCount(security_identifier);
            // Get the value of the very last sub-authority, known as the Relative ID (RID)
            let relative_id = *GetSidSubAuthority(security_identifier, (sub_authority_count - 1) as u32);

            // Free the memory allocated for the security descriptor to prevent a memory leak
            let _ = LocalFree(HLOCAL(security_descriptor.0 as _));
            
            // Return true if the RID is 0x1000 (the standard value for "Low Integrity" or Sandbox)
            return relative_id == 0x1000;
        }

        // If GetAce failed, ensure we still free the security descriptor memory before exiting
        let _ = LocalFree(HLOCAL(security_descriptor.0 as _));
        false // Return false as we couldn't confirm a low integrity label
    }
}

fn main() {
    // Call the function and check if the folder is restricted (Low Integrity)
    if is_folder_low_integrity() {
        // Print the shield icon and "sandbox" if the condition is met
        print!("🛡️ sandbox");
    }
}