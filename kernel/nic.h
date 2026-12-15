#pragma once
#include "k.h"

const char *nic_start(u8 *mac);
bool nic_link(void);
bool nic_send(const void *frame, int size);
int nic_receive(u8 *frame);
