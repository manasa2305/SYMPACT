# SYMPACT


### Secure Your Machines — Peripheral Authentication, Control & Trust

SYMPACT is a cybersecurity project that proposes a pre-trust USB security gateway for identifying peripherals, analyzing suspicious behavior, and making evidence-based trust decisions before granting access to a protected computer.

## Core Objectives

- Identify USB devices using VID, PID, descriptors, and interface information.
- Detect unexpected HID interfaces and suspicious input behavior.
- Maintain device fingerprints and trust records.
- Generate explainable risk assessments.
- Support controlled approval, restriction, and blocking workflows.
- Build toward hardware-enforced USB isolation and USB-to-OS event correlation.

## Initial Implementation

The first development phase focuses on a Linux-based USB identity analyzer, a preliminary Python risk engine, JSON reports, and Raspberry Pi Pico status control.

## Hardware

- Digispark ATtiny85
- Raspberry Pi Pico

## Project Status

Early prototype — software foundation and hardware integration in progress.

**Note:** sympact is a developing research prototype. Its initial classifications are not a guarantee that a USB device is safe.
