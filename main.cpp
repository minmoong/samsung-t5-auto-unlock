#include <stdio.h>
#include <windows.h>
#include <ntddscsi.h>
#include "sha256.h"

#define PASSWORD "asdf"

typedef struct {
    SCSI_PASS_THROUGH_DIRECT sptd;
    ULONG           Filler;
    UCHAR           ucSenseBuf[64];
} SCSI_PASS_THROUGH_DIRECT_WITH_BUFFER;

int main() {
    const DWORD DATA_BUFFER_SIZE = 0x200;

    HANDLE hDevice = NULL;
    UCHAR* dataBuffer = NULL;
    UCHAR* passwordBuffer = NULL;
    UCHAR* dummyBuffer = NULL;

    UCHAR cdb[16] = {
        0x85, 0x08, 0x2e, 0x00,
        0xd5, 0x00, 0x01, 0x00,
        0xd7, 0x00, 0x4f, 0x00,
        0xc2, 0x00, 0xb0, 0x00,
    };
    UCHAR cdb2[16] = {
        0x85, 0x0a, 0x26, 0x00,
        0xd6, 0x00, 0x01, 0x00,
        0xc6, 0x00, 0x4f, 0x00,
        0xc2, 0x00, 0xb0, 0x00,
    };
    UCHAR cdb3[16] = {
        0x85, 0x0a, 0x26, 0x00,
        0xd6, 0x00, 0x01, 0x00,
        0xca, 0x00, 0x4f, 0x00,
        0xc2, 0x00, 0xb0, 0x00,
    };

    SCSI_PASS_THROUGH_DIRECT_WITH_BUFFER sptdwb = { 0 };
    SCSI_PASS_THROUGH_DIRECT_WITH_BUFFER sptdwb2 = { 0 };
    SCSI_PASS_THROUGH_DIRECT_WITH_BUFFER sptdwb3 = { 0 };

    DWORD bytesReturned = 0;
    DWORD bytesReturned2 = 0;
    DWORD bytesReturned3 = 0;

    BOOL success = false;

    UCHAR* hashedPasswordBuffer = NULL;

    printf("Opening SSD...\n");
	// TODO: 더 정확한 방식(VID(Vender ID)와 PID(Product ID)를 이용한 방식)으로 바꾸기기
    hDevice = CreateFile(
        L"\\\\.\\PhysicalDrive1",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL
    );

    if (hDevice == INVALID_HANDLE_VALUE) {
        printf("Failed to open device. Error: %d\n", GetLastError());
        goto cleanup;
    }

    // ================= PACKET 1 =================
	// 두번째 패킷에 쓸 비밀번호를 암호화하기 위한 정보들을 SSD로부터 얻어오는 요청
    
    dataBuffer = (UCHAR*)malloc(DATA_BUFFER_SIZE);
    if (!dataBuffer) {
        printf("Failed to allocate data buffer. Error: %d\n", GetLastError());
        goto cleanup;
    }
    memset(dataBuffer, 0, DATA_BUFFER_SIZE);

    sptdwb.sptd.Length = sizeof(SCSI_PASS_THROUGH_DIRECT);
    sptdwb.sptd.ScsiStatus = 0;
    sptdwb.sptd.PathId = 0;
    sptdwb.sptd.TargetId = 0;
    sptdwb.sptd.Lun = 0;
    sptdwb.sptd.CdbLength = 0x10;
    sptdwb.sptd.SenseInfoLength = 0x20;
    sptdwb.sptd.DataIn = SCSI_IOCTL_DATA_IN;
    sptdwb.sptd.DataTransferLength = DATA_BUFFER_SIZE;
    sptdwb.sptd.TimeOutValue = 0x1e;
    sptdwb.sptd.DataBuffer = dataBuffer;
    sptdwb.sptd.SenseInfoOffset = 0x30;

    memcpy(sptdwb.sptd.Cdb, cdb, sizeof(cdb));

    success = DeviceIoControl(
        hDevice,
        IOCTL_SCSI_PASS_THROUGH_DIRECT,
        &sptdwb,
        sizeof(sptdwb),
        &sptdwb,
        sizeof(sptdwb),
        &bytesReturned,
        NULL
    );

    if (!success) {
        printf("First DeviceIoControl failed. Error: %d\n", GetLastError());
        goto cleanup;
    }

    hashedPasswordBuffer = (UCHAR*)malloc(0x40);
    if (!dataBuffer) {
        printf("Failed to allocate hashed password buffer. Error: %d\n", GetLastError());
        goto cleanup;
    }
    memset(hashedPasswordBuffer, 0, 0x40);
    memcpy(hashedPasswordBuffer, PASSWORD, strnlen(PASSWORD, 0x20));
    memcpy(hashedPasswordBuffer + 0x20, dataBuffer + 0x30, 0x10);

    sha256_easy_hash(hashedPasswordBuffer, 0x30, hashedPasswordBuffer);

    memcpy(hashedPasswordBuffer + 0x20, dataBuffer, 0x10);
    memcpy(hashedPasswordBuffer + 0x30, dataBuffer + 0x10, 0x10);

    sha256_easy_hash(hashedPasswordBuffer, 0x40, hashedPasswordBuffer);


    // ================= PACKET 2 =================
	// 암호화된 비밀번호를 SSD로 전송하는 요청

    passwordBuffer = (UCHAR*)malloc(DATA_BUFFER_SIZE);
    if (!passwordBuffer) {
        printf("Failed to allocate password buffer. Error: %d\n", GetLastError());
        goto cleanup;
    }
    memset(passwordBuffer, 0, DATA_BUFFER_SIZE);
    memcpy(passwordBuffer + 0x20, hashedPasswordBuffer, 0x20);

    sptdwb2.sptd.Length = sizeof(SCSI_PASS_THROUGH_DIRECT);
    sptdwb2.sptd.ScsiStatus = 0;
    sptdwb2.sptd.PathId = 0;
    sptdwb2.sptd.TargetId = 0;
    sptdwb2.sptd.Lun = 0;
    sptdwb2.sptd.CdbLength = 0x10;
    sptdwb2.sptd.SenseInfoLength = 0x20;
    sptdwb2.sptd.DataIn = SCSI_IOCTL_DATA_OUT;
    sptdwb2.sptd.DataTransferLength = DATA_BUFFER_SIZE;
    sptdwb2.sptd.TimeOutValue = 0x1e;
    sptdwb2.sptd.DataBuffer = passwordBuffer;
    sptdwb2.sptd.SenseInfoOffset = 0x30;

    memcpy(sptdwb2.sptd.Cdb, cdb2, sizeof(cdb2));

    success = DeviceIoControl(
        hDevice,
        IOCTL_SCSI_PASS_THROUGH_DIRECT,
        &sptdwb2,
        sizeof(sptdwb2),
        &sptdwb2,
        sizeof(sptdwb2),
        &bytesReturned2,
        NULL
    );

    if (!success) {
        printf("Second DeviceIoControl failed. Error: %d\n", GetLastError());
        goto cleanup;
    }

    if ((sptdwb2.ucSenseBuf[21] & 0x21) != 0 && sptdwb2.ucSenseBuf[11]) {
        printf("Wrong password.\n");
        goto cleanup;
    }

    // ================= PACKET 3 =================

    dummyBuffer = (UCHAR*)malloc(DATA_BUFFER_SIZE);
    if (!dummyBuffer) {
        printf("Failed to allocate dummy buffer. Error: %d\n", GetLastError());
        goto cleanup;
    }
    memset(dummyBuffer, 0, DATA_BUFFER_SIZE);

    sptdwb3.sptd.Length = sizeof(SCSI_PASS_THROUGH_DIRECT);
    sptdwb3.sptd.ScsiStatus = 0;
    sptdwb3.sptd.PathId = 0;
    sptdwb3.sptd.TargetId = 0;
    sptdwb3.sptd.Lun = 0;
    sptdwb3.sptd.CdbLength = 0x10;
    sptdwb3.sptd.SenseInfoLength = 0x20;
    sptdwb3.sptd.DataIn = SCSI_IOCTL_DATA_OUT;
    sptdwb3.sptd.DataTransferLength = DATA_BUFFER_SIZE;
    sptdwb3.sptd.TimeOutValue = 0x1e;
    sptdwb3.sptd.DataBuffer = dummyBuffer;
    sptdwb3.sptd.SenseInfoOffset = 0x30;

    memcpy(sptdwb3.sptd.Cdb, cdb3, sizeof(cdb3));

    success = DeviceIoControl(
        hDevice,
        IOCTL_SCSI_PASS_THROUGH_DIRECT,
        &sptdwb3,
        sizeof(sptdwb3),
        &sptdwb3,
        sizeof(sptdwb3),
        &bytesReturned3,
        NULL
    );

    if (!success) {
        printf("Third DeviceIoControl failed. Error: %d\n", GetLastError());
        goto cleanup;
    }


	// TODO: 더 정확한 unlock sign 찾아내기
    if (sptdwb3.sptd.ScsiStatus == 0x0) {
        printf("Unlock succeed.");
    }
    else {
        printf("Unlock failed.");
    }
    
cleanup:
    CloseHandle(hDevice);

    free(dataBuffer);
    free(passwordBuffer);
    free(dummyBuffer);
    
    return 0;
}

