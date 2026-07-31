#ifndef _DEVTANUKI_H
#define _DEVTANUKI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define DEVTANUKI_CHAR_MAXLEN 4 /* UTF-8 1 character is at most 4 bytes */

struct devtanuki_char {
	__u8 bytes[DEVTANUKI_CHAR_MAXLEN];
	__u8 len; /* 0 = unset (nothing is extracted) */
};

struct devtanuki_buf {
	__u64 ptr; /* char __user * to copy the ciphertext into */
	__u32 len; /* in: capacity of the buffer / out: bytes copied */
};

#define DEVTANUKI_IOC_MAGIC 'T'
#define DEVTANUKI_IOC_SET_CHAR \
	_IOW(DEVTANUKI_IOC_MAGIC, 1, struct devtanuki_char)
#define DEVTANUKI_IOC_GET_CHAR \
	_IOR(DEVTANUKI_IOC_MAGIC, 2, struct devtanuki_char)
#define DEVTANUKI_IOC_GET_CIPHERTEXT \
	_IOWR(DEVTANUKI_IOC_MAGIC, 3, struct devtanuki_buf)

#endif /* _DEVTANUKI_H */
