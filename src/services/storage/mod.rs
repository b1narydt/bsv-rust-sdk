//! Storage module for UHRP file upload and download.
//!
//! Provides StorageUtils for UHRP URL encoding/decoding,
//! StorageUploader for authenticated file uploads, and
//! StorageDownloader for hash-verified downloads.

pub mod storage_utils;

#[cfg(feature = "network")]
pub mod storage_downloader;
#[cfg(feature = "network")]
pub mod storage_uploader;

pub use storage_utils::{get_hash_from_url, get_url_for_file, get_url_for_hash, is_valid_url};

#[cfg(feature = "network")]
pub use storage_downloader::{
    decode_and_verify_uhrp_advertisement, read_compact_size_strict, validate_public_https_url,
    DownloadResult, StorageDownloadAttempt, StorageDownloadFailureReason, StorageDownloader,
    StorageDownloaderConfig, VerifiedUhrpAdvertisement, DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES,
};
#[cfg(feature = "network")]
pub use storage_uploader::{
    build_upload_headers, EstimateCostResult, FindFileData, ProviderCostQuote, RenewFileResult,
    StorageUploader, StorageUploaderConfig, UploadFileResult, UploadListing,
};
