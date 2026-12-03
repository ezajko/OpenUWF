//! PnP Peripheral & Display Containment Engine Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::{
    DisplayTopologyPolicy, PeripheralPolicy, USB_CLASS_AUDIO, USB_CLASS_HID, USB_CLASS_MASS_STORAGE,
};
use openuwf_service::lockdown::peripheral::{
    DisplayMonitorInfo, PnpDeviceInfo, PnpPeripheralControlEngine,
};
use openuwf_service::lockdown::traits::PeripheralControlEngine;

#[test]
fn test_peripheral_engine_default_state() {
    let engine = PnpPeripheralControlEngine::new();
    let status = engine.query_status();
    assert!(!status.is_active);
    assert_eq!(status.connected_devices_count, 0);
    assert_eq!(status.blocked_devices_count, 0);
    assert_eq!(status.connected_monitors_count, 0);
    assert!(engine.violations().is_empty());
}

#[test]
fn test_peripheral_usb_storage_blocked_and_hid_permitted() {
    let mut engine = PnpPeripheralControlEngine::new();
    let policy = PeripheralPolicy::default(); // block_usb_storage: true, allow_hid: true
    assert!(engine.apply_policy(&policy).is_ok());

    // 1. USB Flash Drive (Mass Storage, Class 0x08)
    let flash_drive = PnpDeviceInfo {
        device_id: String::from(r"USBSTOR\DiskKingstonDataTraveler_3.0PMAP"),
        friendly_name: String::from("Kingston DataTraveler 3.0 USB Device"),
        usb_class: Some(USB_CLASS_MASS_STORAGE),
        is_removable: true,
    };
    assert!(!engine.attach_device(flash_drive));
    assert_eq!(engine.violations().len(), 1);
    assert_eq!(engine.violations()[0].action_taken, "BLOCK_PNP_DEVICE");

    // 2. USB Keyboard (HID, Class 0x03)
    let keyboard = PnpDeviceInfo {
        device_id: String::from(r"HID\VID_046D&PID_C31C\7&12A4567"),
        friendly_name: String::from("Logitech USB Keyboard"),
        usb_class: Some(USB_CLASS_HID),
        is_removable: false,
    };
    assert!(engine.attach_device(keyboard));
    assert_eq!(engine.violations().len(), 1); // No new violation

    // 3. USB Audio Headset (Audio, Class 0x01)
    let headset = PnpDeviceInfo {
        device_id: String::from(r"USB\VID_0B0E&PID_0305\Jabra_Evolve"),
        friendly_name: String::from("Jabra Evolve 65 Headset"),
        usb_class: Some(USB_CLASS_AUDIO),
        is_removable: true,
    };
    assert!(engine.attach_device(headset));
    assert_eq!(engine.violations().len(), 1);
}

#[test]
fn test_peripheral_explicit_device_whitelist() {
    let mut engine = PnpPeripheralControlEngine::new();
    let mut policy = PeripheralPolicy::default();

    // Whitelist institutional encrypted USB drive by hardware ID pattern
    policy
        .allowed_device_ids
        .push(String::from(r"USBSTOR\DiskSanDisk_Ultra_Flair*"));

    assert!(engine.apply_policy(&policy).is_ok());

    // Authorized institutional drive (Whitelisted despite being Mass Storage)
    let auth_drive = PnpDeviceInfo {
        device_id: String::from(r"USBSTOR\DiskSanDisk_Ultra_Flair_1.00"),
        friendly_name: String::from("SanDisk Ultra Flair Exam Key"),
        usb_class: Some(USB_CLASS_MASS_STORAGE),
        is_removable: true,
    };
    assert!(engine.attach_device(auth_drive));
    assert!(engine.violations().is_empty());

    // Unauthorized flash drive
    let rogue_drive = PnpDeviceInfo {
        device_id: String::from(r"USBSTOR\DiskGeneric_FlashDisk_2.0"),
        friendly_name: String::from("Generic Rogue Flash Drive"),
        usb_class: Some(USB_CLASS_MASS_STORAGE),
        is_removable: true,
    };
    assert!(!engine.attach_device(rogue_drive));
    assert_eq!(engine.violations().len(), 1);
}

#[test]
fn test_peripheral_explicit_device_blacklist() {
    let mut engine = PnpPeripheralControlEngine::new();
    let mut policy = PeripheralPolicy::default();

    // Blacklist a known BadUSB / Rubber Ducky hardware ID
    policy
        .blocked_device_ids
        .push(String::from(r"HID\VID_16C0&PID_05DF*"));

    assert!(engine.apply_policy(&policy).is_ok());

    // Rogue keystroke injector presenting as HID
    let rubber_ducky = PnpDeviceInfo {
        device_id: String::from(r"HID\VID_16C0&PID_05DF&REV_0100"),
        friendly_name: String::from("USB Keystroke Injector"),
        usb_class: Some(USB_CLASS_HID),
        is_removable: true,
    };

    assert!(!engine.attach_device(rubber_ducky));
    assert_eq!(engine.violations().len(), 1);
    assert_eq!(engine.violations()[0].action_taken, "BLOCK_PNP_DEVICE");
}

#[test]
fn test_peripheral_display_topology_single_enforcement() {
    let mut engine = PnpPeripheralControlEngine::new();
    let policy = PeripheralPolicy {
        display_policy: DisplayTopologyPolicy::EnforceSingleDisplay,
        ..Default::default()
    };
    assert!(engine.apply_policy(&policy).is_ok());

    // 1. Primary Monitor
    let primary_monitor = DisplayMonitorInfo {
        device_name: String::from(r"\\.\DISPLAY1"),
        resolution_width: 1920,
        resolution_height: 1080,
        is_primary: true,
        is_capture_device: false,
    };
    assert!(engine.register_monitor(primary_monitor).unwrap());
    assert!(engine.violations().is_empty());

    // 2. Secondary Monitor (Violation!)
    let secondary_monitor = DisplayMonitorInfo {
        device_name: String::from(r"\\.\DISPLAY2"),
        resolution_width: 1920,
        resolution_height: 1080,
        is_primary: false,
        is_capture_device: false,
    };
    assert!(!engine.register_monitor(secondary_monitor).unwrap());
    assert_eq!(engine.violations().len(), 1);
    assert_eq!(
        engine.violations()[0].action_taken,
        "VIOLATION_SECONDARY_DISPLAY"
    );
}

#[test]
fn test_peripheral_capture_card_detection() {
    let mut engine = PnpPeripheralControlEngine::new();
    let policy = PeripheralPolicy::default();
    assert!(engine.apply_policy(&policy).is_ok());

    // Hardware HDMI Capture Card
    let capture_card = DisplayMonitorInfo {
        device_name: String::from("Elgato Cam Link 4K USB Video Sink"),
        resolution_width: 1920,
        resolution_height: 1080,
        is_primary: false,
        is_capture_device: false,
    };

    assert!(!engine.register_monitor(capture_card).unwrap());
    assert_eq!(engine.violations().len(), 1);
    assert_eq!(engine.violations()[0].action_taken, "REJECT_CAPTURE_CARD");
}

#[test]
fn test_peripheral_apply_and_clear_lifecycle() {
    let mut engine = PnpPeripheralControlEngine::new();
    let policy = PeripheralPolicy::default();

    assert!(engine.apply_policy(&policy).is_ok());
    assert!(engine.query_status().is_active);

    assert!(engine.clear_policy().is_ok());
    assert!(!engine.query_status().is_active);
}

#[test]
fn test_peripheral_rejected_monitor_does_not_leak() {
    let mut engine = PnpPeripheralControlEngine::new();
    let p_policy = PeripheralPolicy {
        display_policy: DisplayTopologyPolicy::EnforceSingleDisplay,
        ..Default::default()
    };
    engine.apply_policy(&p_policy).unwrap();

    // Register primary monitor -> accepted
    assert!(engine
        .register_monitor(DisplayMonitorInfo {
            device_name: String::from("DISPLAY1"),
            resolution_width: 1920,
            resolution_height: 1080,
            is_primary: true,
            is_capture_device: false,
        })
        .unwrap());

    // Capture card -> rejected AND must NOT remain in connected_monitors
    assert!(!engine
        .register_monitor(DisplayMonitorInfo {
            device_name: String::from("Elgato Capture"),
            resolution_width: 1920,
            resolution_height: 1080,
            is_primary: false,
            is_capture_device: true,
        })
        .unwrap());
    assert_eq!(engine.query_status().connected_monitors_count, 1);

    // Secondary monitor -> rejected AND must NOT remain in connected_monitors
    assert!(!engine
        .register_monitor(DisplayMonitorInfo {
            device_name: String::from("DISPLAY2"),
            resolution_width: 1920,
            resolution_height: 1080,
            is_primary: false,
            is_capture_device: false,
        })
        .unwrap());
    assert_eq!(engine.query_status().connected_monitors_count, 1);
}
