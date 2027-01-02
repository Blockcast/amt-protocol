//! FFI Bindings for AMT Protocol
//!
//! Exposes Rust AMT protocol implementation via C-compatible FFI.
//! Used for CGO (Caddy), JNI (Android), and UniFFI (iOS) bindings.
//!
//! ## Memory Management
//!
//! The FFI uses opaque handles for gateway instances. Callers must:
//! - Call `amt_gateway_new` to create a gateway, receiving a handle
//! - Call `amt_gateway_free` when done to release memory
//! - All byte buffers returned are owned by Rust - call `amt_buffer_free` to release
//!
//! ## Error Handling
//!
//! Functions return error codes via `AmtResult`. Zero indicates success,
//! non-zero indicates an error. Call `amt_error_message` to get error details.

use std::ffi::{c_char, c_void, CStr, CString};
use std::net::IpAddr;
use std::ptr;
use std::sync::Arc;

use crate::config::AmtConfig;
use crate::gateway::AmtGateway;
use crate::messages::AmtMessage;
use crate::platform::ffi_platform::FfiPlatform;

/// Opaque handle to AMT Gateway
pub type AmtGatewayHandle = *mut c_void;

/// Result codes for FFI functions
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmtResult {
    /// Operation succeeded
    Ok = 0,
    /// Invalid argument provided
    InvalidArgument = 1,
    /// Invalid state for operation
    InvalidState = 2,
    /// Invalid nonce in response
    InvalidNonce = 3,
    /// No response MAC available
    NoResponseMac = 4,
    /// Message decode error
    DecodeError = 5,
    /// Memory allocation error
    AllocationError = 6,
    /// Null pointer provided
    NullPointer = 7,
    /// No Gateway Address fields from the relay, so no Teardown can be built
    NoGatewayAddress = 8,
    /// The relay stopped answering a live flow, repeatedly; take another relay
    RelayDead = 9,
    /// Unknown error
    Unknown = 99,
}

impl From<crate::error::AmtError> for AmtResult {
    fn from(err: crate::error::AmtError) -> Self {
        match err {
            crate::error::AmtError::InvalidState => AmtResult::InvalidState,
            crate::error::AmtError::InvalidNonce => AmtResult::InvalidNonce,
            crate::error::AmtError::NoResponseMac => AmtResult::NoResponseMac,
            crate::error::AmtError::NoGatewayAddress => AmtResult::NoGatewayAddress,
            crate::error::AmtError::InvalidMessage(_) => AmtResult::DecodeError,
            crate::error::AmtError::UnexpectedMessage => AmtResult::InvalidArgument,
            crate::error::AmtError::RelayDead => AmtResult::RelayDead,
            crate::error::AmtError::IoError(_) => AmtResult::Unknown,
            // Subscription-layer errors (M1)
            crate::error::AmtError::FamilyMismatch => AmtResult::InvalidArgument,
            crate::error::AmtError::TunnelFull => AmtResult::InvalidArgument,
            crate::error::AmtError::DiscoveryFailed => AmtResult::Unknown,
            crate::error::AmtError::QueryFailed => AmtResult::Unknown,
            crate::error::AmtError::MalformedInner => AmtResult::DecodeError,
            crate::error::AmtError::ShutdownInProgress => AmtResult::InvalidState,
        }
    }
}

/// Gateway state enum for FFI
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmtGatewayState {
    Idle = 0,
    Discovering = 1,
    Requesting = 2,
    Querying = 3,
    Active = 4,
    Closed = 5,
}

impl From<crate::gateway::GatewayState> for AmtGatewayState {
    fn from(state: crate::gateway::GatewayState) -> Self {
        match state {
            crate::gateway::GatewayState::Idle => AmtGatewayState::Idle,
            crate::gateway::GatewayState::Discovering => AmtGatewayState::Discovering,
            crate::gateway::GatewayState::Requesting => AmtGatewayState::Requesting,
            crate::gateway::GatewayState::Querying => AmtGatewayState::Querying,
            crate::gateway::GatewayState::Active => AmtGatewayState::Active,
            crate::gateway::GatewayState::Closed => AmtGatewayState::Closed,
        }
    }
}

/// Buffer returned from FFI functions
///
/// Caller must free with `amt_buffer_free`
#[repr(C)]
pub struct AmtBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

impl AmtBuffer {
    fn from_vec(mut vec: Vec<u8>) -> Self {
        let ptr = vec.as_mut_ptr();
        let len = vec.len();
        let capacity = vec.capacity();
        std::mem::forget(vec);
        AmtBuffer {
            data: ptr,
            len,
            capacity,
        }
    }

    fn null() -> Self {
        AmtBuffer {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }
}

// ============================================================================
// Gateway Lifecycle
// ============================================================================

/// Create a new AMT Gateway
///
/// # Arguments
/// - `relay_address`: Null-terminated C string with relay IP address
/// - `relay_port`: Relay port (use 0 for default 2268)
/// - `out_handle`: Pointer to receive gateway handle
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `relay_address` must point to a valid NUL-terminated string and `out_handle`
/// must be valid for writing one handle.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_new(
    relay_address: *const c_char,
    relay_port: u16,
    out_handle: *mut AmtGatewayHandle,
) -> AmtResult {
    if relay_address.is_null() || out_handle.is_null() {
        return AmtResult::NullPointer;
    }

    let relay_str = unsafe {
        match CStr::from_ptr(relay_address).to_str() {
            Ok(s) => s,
            Err(_) => return AmtResult::InvalidArgument,
        }
    };

    let addr: IpAddr = match relay_str.parse() {
        Ok(a) => a,
        Err(_) => return AmtResult::InvalidArgument,
    };

    let port = if relay_port == 0 {
        None
    } else {
        Some(relay_port)
    };

    let config = AmtConfig::new(addr, port);

    let platform = Arc::new(FfiPlatform::new());
    let gateway = Box::new(AmtGateway::new(config, platform));
    let handle = Box::into_raw(gateway) as AmtGatewayHandle;

    unsafe {
        *out_handle = handle;
    }

    AmtResult::Ok
}

/// Free an AMT Gateway
///
/// # Arguments
/// - `handle`: Gateway handle from `amt_gateway_new`
///
/// # Safety
/// `handle` must be null or a live handle previously returned by
/// `amt_gateway_new` that has not already been freed. No other operation may
/// access the gateway while it is being freed.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_free(handle: AmtGatewayHandle) {
    if !handle.is_null() {
        unsafe {
            drop(Box::from_raw(handle as *mut AmtGateway<FfiPlatform>));
        }
    }
}

/// Free a buffer returned from FFI functions
///
/// # Arguments
/// - `buffer`: Buffer to free
///
/// # Safety
/// If `buffer.data` is non-null, `buffer` must be a buffer previously returned
/// by this library, with its `data`, `len`, and `capacity` fields unchanged and
/// not already freed. No other operation may access the buffer while it is
/// being freed.
#[no_mangle]
pub unsafe extern "C" fn amt_buffer_free(buffer: AmtBuffer) {
    if !buffer.data.is_null() {
        unsafe {
            drop(Vec::from_raw_parts(
                buffer.data,
                buffer.len,
                buffer.capacity,
            ));
        }
    }
}

// ============================================================================
// Gateway State
// ============================================================================

/// Get current gateway state
///
/// # Arguments
/// - `handle`: Gateway handle
///
/// # Returns
/// Current state as AmtGatewayState
///
/// # Safety
/// `handle` must be null or a live handle previously returned by
/// `amt_gateway_new`. No other operation may mutate or free the gateway while
/// its state is being read.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_state(handle: AmtGatewayHandle) -> AmtGatewayState {
    if handle.is_null() {
        return AmtGatewayState::Idle;
    }

    let gateway = unsafe { &*(handle as *const AmtGateway<FfiPlatform>) };
    gateway.state().into()
}

/// Get current relay port
///
/// # Arguments
/// - `handle`: Gateway handle
///
/// # Returns
/// Current relay port
///
/// # Safety
/// `handle` must be null or a live handle previously returned by
/// `amt_gateway_new`. No other operation may mutate or free the gateway while
/// its relay port is being read.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_relay_port(handle: AmtGatewayHandle) -> u16 {
    if handle.is_null() {
        return 0;
    }

    let gateway = unsafe { &*(handle as *const AmtGateway<FfiPlatform>) };
    gateway.relay_port()
}

// ============================================================================
// Protocol Operations
// ============================================================================

/// Start relay discovery
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `out_message`: Pointer to receive encoded message buffer
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `handle` must be a valid handle returned by this library, and `out_message`
/// must be valid for writing one buffer.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_start_discovery(
    handle: AmtGatewayHandle,
    out_message: *mut AmtBuffer,
) -> AmtResult {
    if handle.is_null() || out_message.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };

    match gateway.start_discovery() {
        Ok(msg) => {
            let encoded = msg.encode();
            unsafe {
                *out_message = AmtBuffer::from_vec(encoded);
            }
            AmtResult::Ok
        }
        Err(e) => {
            unsafe {
                *out_message = AmtBuffer::null();
            }
            e.into()
        }
    }
}

/// Handle relay advertisement response
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `data`: Advertisement message bytes
/// - `len`: Length of data
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `handle` must be a valid handle returned by this library. `data` must point
/// to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_handle_advertisement(
    handle: AmtGatewayHandle,
    data: *const u8,
    len: usize,
) -> AmtResult {
    if handle.is_null() || data.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };

    let msg = match AmtMessage::decode(bytes) {
        Ok(m) => m,
        Err(_) => return AmtResult::DecodeError,
    };

    match msg {
        AmtMessage::RelayAdvertisement {
            nonce,
            relay_address,
        } => match gateway.handle_advertisement(nonce, relay_address) {
            Ok(()) => AmtResult::Ok,
            Err(e) => e.into(),
        },
        _ => AmtResult::InvalidArgument,
    }
}

/// Request membership
///
/// Every call mints a new nonce and a Query answering an earlier one is refused,
/// so retransmit by resending the returned bytes.
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `p_flag`: Prefer native multicast flag
/// - `out_message`: Pointer to receive encoded message buffer
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `handle` must be a valid handle returned by this library, and `out_message`
/// must be valid for writing one buffer.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_request_membership(
    handle: AmtGatewayHandle,
    p_flag: bool,
    out_message: *mut AmtBuffer,
) -> AmtResult {
    if handle.is_null() || out_message.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };

    match gateway.request_membership(p_flag) {
        Ok(msg) => {
            let encoded = msg.encode();
            unsafe {
                *out_message = AmtBuffer::from_vec(encoded);
            }
            AmtResult::Ok
        }
        Err(e) => {
            unsafe {
                *out_message = AmtBuffer::null();
            }
            e.into()
        }
    }
}

/// Handle membership query response
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `data`: Query message bytes
/// - `len`: Length of data
/// - `out_query_data`: Pointer to receive IGMP/MLD query data
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `handle` must be a valid handle returned by this library; `data` must point
/// to `len` readable bytes; and `out_query_data` must be valid for writing one buffer.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_handle_query(
    handle: AmtGatewayHandle,
    data: *const u8,
    len: usize,
    out_query_data: *mut AmtBuffer,
) -> AmtResult {
    if out_query_data.is_null() {
        return AmtResult::NullPointer;
    }
    // First, so that the caller can free it whatever happens next.
    unsafe {
        *out_query_data = AmtBuffer::null();
    }
    if handle.is_null() || data.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };

    let msg = match AmtMessage::decode(bytes) {
        Ok(m) => m,
        Err(_) => return AmtResult::DecodeError,
    };

    match msg {
        AmtMessage::MembershipQuery {
            request_nonce,
            response_mac,
            query_data,
            gateway_address,
        } => match gateway.handle_query(request_nonce, response_mac, query_data, gateway_address) {
            Ok(data) => {
                unsafe {
                    *out_query_data = AmtBuffer::from_vec(data);
                }
                AmtResult::Ok
            }
            Err(e) => e.into(),
        },
        _ => AmtResult::InvalidArgument,
    }
}

/// Send membership update
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `report_data`: IGMP/MLD report bytes
/// - `report_len`: Length of report data
/// - `out_message`: Pointer to receive encoded message buffer
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `handle` must be a valid handle returned by this library; `report_data` must
/// point to `report_len` readable bytes; and `out_message` must be valid for writing.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_send_update(
    handle: AmtGatewayHandle,
    report_data: *const u8,
    report_len: usize,
    out_message: *mut AmtBuffer,
) -> AmtResult {
    if handle.is_null() || report_data.is_null() || out_message.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };
    let report = unsafe { std::slice::from_raw_parts(report_data, report_len) }.to_vec();

    match gateway.send_update(report) {
        Ok(msg) => {
            let encoded = msg.encode();
            unsafe {
                *out_message = AmtBuffer::from_vec(encoded);
            }
            AmtResult::Ok
        }
        Err(e) => {
            unsafe {
                *out_message = AmtBuffer::null();
            }
            e.into()
        }
    }
}

/// Handle multicast data
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `data`: Data message bytes
/// - `len`: Length of data
/// - `out_packet`: Pointer to receive IP packet
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `handle` must be a valid handle returned by this library; `data` must point
/// to `len` readable bytes; and `out_packet` must be valid for writing.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_handle_data(
    handle: AmtGatewayHandle,
    data: *const u8,
    len: usize,
    out_packet: *mut AmtBuffer,
) -> AmtResult {
    if out_packet.is_null() {
        return AmtResult::NullPointer;
    }
    // First, so that the caller can free it whatever happens next.
    unsafe {
        *out_packet = AmtBuffer::null();
    }
    if handle.is_null() || data.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &*(handle as *const AmtGateway<FfiPlatform>) };
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };

    let msg = match AmtMessage::decode(bytes) {
        Ok(m) => m,
        Err(_) => return AmtResult::DecodeError,
    };

    match msg {
        AmtMessage::MulticastData { ip_packet } => match gateway.handle_data(ip_packet) {
            Ok(packet) => {
                unsafe {
                    *out_packet = AmtBuffer::from_vec(packet);
                }
                AmtResult::Ok
            }
            Err(e) => e.into(),
        },
        _ => AmtResult::InvalidArgument,
    }
}

/// Send teardown message
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `out_message`: Pointer to receive encoded message buffer
///
/// # Returns
/// AmtResult indicating success or failure. `NoGatewayAddress` means the
/// relay's last Membership Query did not set the G flag, so it does not
/// support Teardown and there is nothing to send (RFC 7450 §5.2.3.7).
///
/// # Safety
/// `handle` must be a valid handle returned by this library, and `out_message`
/// must be valid for writing one buffer.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_send_teardown(
    handle: AmtGatewayHandle,
    out_message: *mut AmtBuffer,
) -> AmtResult {
    if handle.is_null() || out_message.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };

    match gateway.send_teardown() {
        Ok(msg) => {
            let encoded = msg.encode();
            unsafe {
                *out_message = AmtBuffer::from_vec(encoded);
            }
            AmtResult::Ok
        }
        Err(e) => {
            unsafe {
                *out_message = AmtBuffer::null();
            }
            e.into()
        }
    }
}

/// Teardown owed after a Membership Query that reported a new gateway
/// endpoint
///
/// RFC 7450 §5.2.3.7.1: when the relay's Query reports a gateway endpoint
/// other than the one the last Membership Update was sent from (a NAT
/// rebinding, say), the relay still forwards to the tunnel at the old one.
/// The Teardown returned here names that endpoint, with the nonce and MAC of
/// the Query behind the last Update, so the relay stops that tunnel and not
/// the one the next Update creates. Call this after `amt_gateway_handle_query`
/// and before the `amt_gateway_send_update` answering that Query, and send
/// the Teardown, if any, to the relay first. The gateway state is unchanged.
///
/// # Arguments
/// - `handle`: Gateway handle
/// - `out_message`: Pointer to receive the encoded Teardown, or a null buffer
///   (`data` null, `len` 0) when none is owed
///
/// # Returns
/// `Ok` whether or not a Teardown is owed
///
/// # Safety
/// `handle` must be a valid handle returned by this library, and `out_message`
/// must be valid for writing one buffer.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_rebind_teardown(
    handle: AmtGatewayHandle,
    out_message: *mut AmtBuffer,
) -> AmtResult {
    if handle.is_null() || out_message.is_null() {
        return AmtResult::NullPointer;
    }

    let gateway = unsafe { &*(handle as *const AmtGateway<FfiPlatform>) };
    let teardown = match gateway.rebind_teardown() {
        Some(msg) => AmtBuffer::from_vec(msg.encode()),
        None => AmtBuffer::null(),
    };

    unsafe {
        *out_message = teardown;
    }
    AmtResult::Ok
}

/// Reset gateway to idle state
///
/// # Arguments
/// - `handle`: Gateway handle
///
/// # Safety
/// `handle` must be null or a live handle previously returned by
/// `amt_gateway_new`. No other operation may access the gateway concurrently
/// while it is being reset.
#[no_mangle]
pub unsafe extern "C" fn amt_gateway_reset(handle: AmtGatewayHandle) {
    if !handle.is_null() {
        let gateway = unsafe { &mut *(handle as *mut AmtGateway<FfiPlatform>) };
        gateway.reset();
    }
}

// ============================================================================
// DRIAD Support
// ============================================================================

/// Build DRIAD query name for source address
///
/// # Arguments
/// - `source_address`: Null-terminated C string with source IP address
/// - `out_query`: Pointer to receive query name (null-terminated C string)
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// `source_address` must point to a valid NUL-terminated string and `out_query`
/// must be valid for writing one string pointer.
///
/// # Note
/// Caller must free the returned string with `amt_string_free`
#[no_mangle]
pub unsafe extern "C" fn amt_driad_build_query(
    source_address: *const c_char,
    out_query: *mut *mut c_char,
) -> AmtResult {
    if source_address.is_null() || out_query.is_null() {
        return AmtResult::NullPointer;
    }

    let source_str = unsafe {
        match CStr::from_ptr(source_address).to_str() {
            Ok(s) => s,
            Err(_) => return AmtResult::InvalidArgument,
        }
    };

    let addr: IpAddr = match source_str.parse() {
        Ok(a) => a,
        Err(_) => return AmtResult::InvalidArgument,
    };

    let query = crate::driad::DriadResolver::build_query(addr);

    match CString::new(query) {
        Ok(cstr) => {
            unsafe {
                *out_query = cstr.into_raw();
            }
            AmtResult::Ok
        }
        Err(_) => AmtResult::AllocationError,
    }
}

/// Free a string returned from FFI functions
///
/// # Arguments
/// - `s`: String to free
///
/// # Safety
/// `s` must be a string pointer previously returned by this library, or null.
#[no_mangle]
pub unsafe extern "C" fn amt_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            drop(CString::from_raw(s));
        }
    }
}

// ============================================================================
// IGMP Report Generation
// ============================================================================

/// Create an IGMPv3 SSM join report with IP encapsulation
///
/// Creates a complete IP-encapsulated IGMPv3 membership report for joining
/// a source-specific multicast group.
///
/// # Arguments
/// - `source_address`: Null-terminated C string with multicast source IP (IPv4)
/// - `group_address`: Null-terminated C string with multicast group IP (IPv4)
/// - `out_report`: Pointer to receive encoded report buffer
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// Both address pointers must point to valid NUL-terminated strings and
/// `out_report` must be valid for writing one buffer.
#[no_mangle]
pub unsafe extern "C" fn amt_igmp_ssm_join(
    source_address: *const c_char,
    group_address: *const c_char,
    out_report: *mut AmtBuffer,
) -> AmtResult {
    if source_address.is_null() || group_address.is_null() || out_report.is_null() {
        return AmtResult::NullPointer;
    }

    let source_str = unsafe {
        match CStr::from_ptr(source_address).to_str() {
            Ok(s) => s,
            Err(_) => return AmtResult::InvalidArgument,
        }
    };

    let group_str = unsafe {
        match CStr::from_ptr(group_address).to_str() {
            Ok(s) => s,
            Err(_) => return AmtResult::InvalidArgument,
        }
    };

    let source: std::net::Ipv4Addr = match source_str.parse() {
        Ok(a) => a,
        Err(_) => return AmtResult::InvalidArgument,
    };

    let group: std::net::Ipv4Addr = match group_str.parse() {
        Ok(a) => a,
        Err(_) => return AmtResult::InvalidArgument,
    };

    // Create SSM join report
    let mut report = crate::igmp::IgmpV3Report::new();
    report.add_record(crate::igmp::IgmpRecord::ssm_join(group, source));

    // Encode with IP encapsulation
    let encoded = report.encode_with_ip(source, group);

    unsafe {
        *out_report = AmtBuffer::from_vec(encoded);
    }

    AmtResult::Ok
}

/// Create an IGMPv3 multi-group SSM join report with IP encapsulation
///
/// Creates a complete IP-encapsulated IGMPv3 membership report for joining
/// multiple source-specific multicast groups from the same source.
///
/// # Arguments
/// - `source_address`: Null-terminated C string with multicast source IP (IPv4)
/// - `group_addresses`: Array of null-terminated C strings with group IPs
/// - `num_groups`: Number of groups in the array
/// - `out_report`: Pointer to receive encoded report buffer
///
/// # Returns
/// AmtResult indicating success or failure
///
/// # Safety
/// The address pointers must point to valid NUL-terminated strings, the group
/// array must contain `num_groups` valid pointers, and `out_report` must be valid for writing.
#[no_mangle]
pub unsafe extern "C" fn amt_igmp_ssm_join_multi(
    source_address: *const c_char,
    group_addresses: *const *const c_char,
    num_groups: usize,
    out_report: *mut AmtBuffer,
) -> AmtResult {
    if source_address.is_null()
        || group_addresses.is_null()
        || out_report.is_null()
        || num_groups == 0
    {
        return AmtResult::NullPointer;
    }

    let source_str = unsafe {
        match CStr::from_ptr(source_address).to_str() {
            Ok(s) => s,
            Err(_) => return AmtResult::InvalidArgument,
        }
    };

    let source: std::net::Ipv4Addr = match source_str.parse() {
        Ok(a) => a,
        Err(_) => return AmtResult::InvalidArgument,
    };

    // Parse all group addresses
    let mut groups = Vec::with_capacity(num_groups);
    for i in 0..num_groups {
        let group_ptr = unsafe { *group_addresses.add(i) };
        if group_ptr.is_null() {
            return AmtResult::NullPointer;
        }

        let group_str = unsafe {
            match CStr::from_ptr(group_ptr).to_str() {
                Ok(s) => s,
                Err(_) => return AmtResult::InvalidArgument,
            }
        };

        let group: std::net::Ipv4Addr = match group_str.parse() {
            Ok(a) => a,
            Err(_) => return AmtResult::InvalidArgument,
        };

        groups.push(group);
    }

    // Create SSM join report with all groups
    let mut report = crate::igmp::IgmpV3Report::new();
    for group in &groups {
        report.add_record(crate::igmp::IgmpRecord::ssm_join(*group, source));
    }

    // Use first group for IP header destination (common practice)
    let first_group = groups[0];
    let encoded = report.encode_with_ip(source, first_group);

    unsafe {
        *out_report = AmtBuffer::from_vec(encoded);
    }

    AmtResult::Ok
}

// ============================================================================
// Version Info
// ============================================================================

/// Get library version
///
/// # Returns
/// Null-terminated C string with version (static, do not free)
#[no_mangle]
pub extern "C" fn amt_version() -> *const c_char {
    static VERSION: &[u8] = b"0.1.0\0";
    VERSION.as_ptr() as *const c_char
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::GatewayAddress;

    /// The bytes of a buffer this library returned, freeing it; `None` for a
    /// null buffer.
    fn take(buffer: AmtBuffer) -> Option<Vec<u8>> {
        if buffer.data.is_null() {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(buffer.data, buffer.len) }.to_vec();
        unsafe { amt_buffer_free(buffer) };
        Some(bytes)
    }

    fn call(f: impl FnOnce(*mut AmtBuffer) -> AmtResult) -> Option<Vec<u8>> {
        let mut out = AmtBuffer::null();
        assert_eq!(f(&mut out), AmtResult::Ok);
        take(out)
    }

    fn query(nonce: u32, mac: [u8; 6], gateway_address: GatewayAddress) -> Vec<u8> {
        AmtMessage::MembershipQuery {
            request_nonce: nonce,
            response_mac: mac,
            query_data: vec![0x11; 12],
            gateway_address: Some(gateway_address),
        }
        .encode()
    }

    /// go-amt's keepalive cycle (Request, Query, Update) over the C ABI. After
    /// a Query that reports a new endpoint, `amt_gateway_rebind_teardown`
    /// returns the RFC 7450 §5.2.3.7.1 Teardown for the old one until the
    /// Update answering that Query is built, and a null buffer otherwise.
    #[test]
    fn rebind_teardown_over_the_c_abi() {
        let relay = CString::new("192.0.2.1").unwrap();
        let mut handle: AmtGatewayHandle = ptr::null_mut();
        assert_eq!(
            unsafe { amt_gateway_new(relay.as_ptr(), 0, &mut handle) },
            AmtResult::Ok
        );

        let request = call(|out| unsafe { amt_gateway_request_membership(handle, false, out) })
            .expect("a Request");
        let nonce = match AmtMessage::decode(&request).unwrap() {
            AmtMessage::Request { request_nonce, .. } => request_nonce,
            other => panic!("Expected Request, got {other:?}"),
        };

        let tunnel =
            GatewayAddress::from("203.0.113.9:40001".parse::<std::net::SocketAddr>().unwrap());
        let tunnel_mac = [1, 2, 3, 4, 5, 6];
        let initial = query(nonce, tunnel_mac, tunnel);
        call(|out| unsafe {
            amt_gateway_handle_query(handle, initial.as_ptr(), initial.len(), out)
        });
        assert_eq!(
            call(|out| unsafe { amt_gateway_rebind_teardown(handle, out) }),
            None,
            "no tunnel before the first Update"
        );
        let report = [0x22];
        call(|out| unsafe { amt_gateway_send_update(handle, report.as_ptr(), report.len(), out) });

        let request = call(|out| unsafe { amt_gateway_request_membership(handle, false, out) })
            .expect("a keepalive Request");
        let moved_nonce = match AmtMessage::decode(&request).unwrap() {
            AmtMessage::Request { request_nonce, .. } => request_nonce,
            other => panic!("Expected Request, got {other:?}"),
        };
        let moved =
            GatewayAddress::from("203.0.113.9:40002".parse::<std::net::SocketAddr>().unwrap());
        let moved_query = query(moved_nonce, [6, 5, 4, 3, 2, 1], moved);
        call(|out| unsafe {
            amt_gateway_handle_query(handle, moved_query.as_ptr(), moved_query.len(), out)
        });
        let teardown = call(|out| unsafe { amt_gateway_rebind_teardown(handle, out) })
            .expect("a Teardown for the old endpoint");
        assert_eq!(
            AmtMessage::decode(&teardown).unwrap(),
            AmtMessage::Teardown {
                request_nonce: nonce,
                response_mac: tunnel_mac,
                gateway_address: tunnel,
            }
        );
        assert_eq!(
            unsafe { amt_gateway_state(handle) },
            AmtGatewayState::Querying
        );

        call(|out| unsafe { amt_gateway_send_update(handle, report.as_ptr(), report.len(), out) });
        assert_eq!(
            call(|out| unsafe { amt_gateway_rebind_teardown(handle, out) }),
            None,
            "nothing owed once the Update from the new endpoint is built"
        );

        assert_eq!(
            unsafe { amt_gateway_rebind_teardown(ptr::null_mut(), &mut AmtBuffer::null()) },
            AmtResult::NullPointer
        );
        assert_eq!(
            unsafe { amt_gateway_rebind_teardown(handle, ptr::null_mut()) },
            AmtResult::NullPointer
        );
        unsafe { amt_gateway_free(handle) };
    }

    /// So that a caller can free the buffer after any error of a message.
    #[test]
    fn a_message_that_cannot_be_read_leaves_a_null_buffer() {
        let relay = CString::new("192.0.2.1").unwrap();
        let mut handle: AmtGatewayHandle = ptr::null_mut();
        assert_eq!(
            unsafe { amt_gateway_new(relay.as_ptr(), 0, &mut handle) },
            AmtResult::Ok
        );
        for handle_message in [amt_gateway_handle_query, amt_gateway_handle_data] {
            // An empty message may have no address, as from `std::vector::data()`.
            for (data, len, want) in [
                ([4].as_ptr(), 1, AmtResult::DecodeError),
                (ptr::null(), 0, AmtResult::NullPointer),
            ] {
                let mut out = AmtBuffer {
                    data: ptr::dangling_mut(),
                    len: 1,
                    capacity: 1,
                };
                assert_eq!(unsafe { handle_message(handle, data, len, &mut out) }, want);
                assert!(out.data.is_null(), "{want:?}");
                assert_eq!((out.len, out.capacity), (0, 0));
            }
        }
        unsafe { amt_gateway_free(handle) };
    }
}
