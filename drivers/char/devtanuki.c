#include <linux/container_of.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/cdev.h>
#include <linux/gfp_types.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/kdev_t.h>
#include <linux/fs.h>
#include <linux/moduleparam.h>
#include <linux/stat.h>
#include <linux/printk.h>
#include <linux/module.h>
#include <linux/string.h>

#include "devtanuki.h"

MODULE_DESCRIPTION("tanuki device");
MODULE_LICENSE("GPL2");

#define DEVTANUKI_DEV_NAME "devtanuki"

static size_t buf_size = 256;
module_param(buf_size, ulong, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(buf_size, "buffer size (byte)");

static int major = 0;
module_param(major, int, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(major, "major number of device");

static int devtanuki_minor = 0;

// number of minor devices which this driver treat
static int nr_devs = 4;
module_param(nr_devs, int, S_IRUGO | S_IWUSR);
MODULE_PARM_DESC(nr_devs, "number of minor devices");

#define PROCFS_NAME_PREFIX "driver/devtanuki"

struct devtanuki {
	struct cdev cdev;
	char *buf; // ciphertext, written by write()
	size_t written_size;

	struct devtanuki_char extract; // the character to extract "nuku (抜く)"

	char *plain_buf; // decrypted text, derived from buf + extract
	size_t plain_size;
};

static struct devtanuki *devtanuki_devs = NULL;

// Recompute dev->plain_buf/plain_size from dev->buf/written_size and
// dev->extract. UTF-8 is self-synchronizing (a continuation byte
// 10xxxxxx can never equal a lead byte of a valid encoded character),
// so a plain byte-string match against extract.bytes can only ever
// align on real character boundaries.
static void devtanuki_recompute_plain(struct devtanuki *dev)
{
	size_t i = 0, o = 0;
	u8 len = dev->extract.len;

	while (i < dev->written_size) {
		if (len > 0 && i + len <= dev->written_size &&
		    memcmp(dev->buf + i, dev->extract.bytes, len) == 0) {
			i += len;
			continue;
		}
		dev->plain_buf[o++] = dev->buf[i++];
	}
	dev->plain_buf[o] = '\0';
	dev->plain_size = o;
}

static ssize_t devtanuki_copy_out(const char *data, size_t data_size,
				  char __user *buf, size_t count, loff_t *f_pos)
{
	size_t size;

	if (*f_pos > data_size)
		return 0;

	size = count > data_size - *f_pos ? data_size - *f_pos : count;

	if (copy_to_user(buf, data + *f_pos, size))
		return -EFAULT;

	*f_pos += size;

	return size;
}

static int devtanuki_open(struct inode *inode, struct file *file)
{
	struct devtanuki *dev;
	dev = container_of(inode->i_cdev, struct devtanuki, cdev);
	file->private_data = dev;
	i_size_write(file_inode(file), dev->plain_size);

	printk(KERN_INFO "devtanuki opened\n");

	return 0;
}

static int devtanuki_release(struct inode *inode, struct file *file)
{
	printk(KERN_INFO "devtanuki released\n");
	return 0;
}

static ssize_t devtanuki_read(struct file *file, char __user *buf, size_t count,
			      loff_t *f_pos)
{
	struct devtanuki *dev = file->private_data;
	ssize_t ret = devtanuki_copy_out(dev->plain_buf, dev->plain_size, buf,
					 count, f_pos);

	printk(KERN_INFO "devtanuki read: count=%ld, f_pos=%lld\n", count,
	       *f_pos);

	return ret;
}

static ssize_t devtanuki_write(struct file *file, const char __user *buf,
			       size_t count, loff_t *f_pos)
{
	loff_t offset;
	struct devtanuki *dev = file->private_data;

	if (*f_pos > dev->written_size)
		return -EINVAL;

	offset = *f_pos;
	size_t size = count > (buf_size - offset - 1) ?
			      (buf_size - offset - 1) :
			      count;

	if (copy_from_user((dev->buf + offset), buf, size)) {
		return -EFAULT;
	}
	dev->buf[offset + size] = '\0';
	dev->written_size = offset + size;
	*f_pos += size;

	devtanuki_recompute_plain(dev);
	i_size_write(file_inode(file), dev->plain_size);

	printk(KERN_INFO "devtanuki write\n");
	return size;
}

static long devtanuki_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	struct devtanuki *dev = file->private_data;

	switch (cmd) {
	case DEVTANUKI_IOC_SET_CHAR: {
		struct devtanuki_char c;

		if (copy_from_user(&c, (void __user *)arg, sizeof(c)))
			return -EFAULT;
		if (c.len == 0 || c.len > DEVTANUKI_CHAR_MAXLEN)
			return -EINVAL;

		dev->extract = c;
		devtanuki_recompute_plain(dev);
		i_size_write(file_inode(file), dev->plain_size);
		return 0;
	}
	case DEVTANUKI_IOC_GET_CHAR:
		if (copy_to_user((void __user *)arg, &dev->extract,
				 sizeof(dev->extract)))
			return -EFAULT;
		return 0;
	case DEVTANUKI_IOC_GET_CIPHERTEXT: {
		struct devtanuki_buf ub;
		loff_t pos = 0;
		ssize_t copied;

		if (copy_from_user(&ub, (void __user *)arg, sizeof(ub)))
			return -EFAULT;

		copied = devtanuki_copy_out(
			dev->buf, dev->written_size,
			(char __user *)(unsigned long)ub.ptr, ub.len, &pos);
		if (copied < 0)
			return copied;

		ub.len = copied;
		if (copy_to_user((void __user *)arg, &ub, sizeof(ub)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static int devtanuki_proc_open(struct inode *inode, struct file *file)
{
	struct devtanuki *dev = pde_data(inode);
	file->private_data = dev;

	printk(KERN_INFO "devtanuki(procfs) opened\n");

	return 0;
}

struct file_operations devtanuki_fops = {
	.open = devtanuki_open,
	.release = devtanuki_release,
	.read = devtanuki_read,
	.write = devtanuki_write,
	.unlocked_ioctl = devtanuki_ioctl,
	.llseek = default_llseek,
};

struct proc_ops devtanuki_proc_fops = {
	.proc_open = devtanuki_proc_open,
	.proc_release = devtanuki_release,
	.proc_read = devtanuki_read,
	.proc_write = devtanuki_write,
	.proc_ioctl = devtanuki_ioctl,
	.proc_lseek = default_llseek,
};

static int __init devtanuki_init(void)
{
	int result;
	dev_t dev;

	if (major) {
		dev = MKDEV(major, devtanuki_minor);
		result = register_chrdev_region(dev, nr_devs,
						DEVTANUKI_DEV_NAME);
	} else {
		result = alloc_chrdev_region(&dev, major, nr_devs,
					     DEVTANUKI_DEV_NAME);
		major = MAJOR(dev);
	}

	if (result)
		goto fail;

	// device structs initialization
	devtanuki_devs = (struct devtanuki *)kmalloc(
		sizeof(struct devtanuki) * nr_devs, GFP_KERNEL);
	for (int i = 0; i < nr_devs; i++) {
		struct devtanuki *dev = devtanuki_devs + i;
		dev_t devno = MKDEV(major, devtanuki_minor + i);
		struct proc_dir_entry *entry;
		// prefix +  i (32 bit = around 10 characters in decimal) + '\0'
		char procfs_name_buf[sizeof(PROCFS_NAME_PREFIX) + 12];

		// device buffer initialization
		dev->written_size = 0;
		dev->buf = (char *)kmalloc(buf_size, GFP_KERNEL);
		dev->buf[0] = '\0';

		dev->extract.len = 0;
		dev->plain_size = 0;
		dev->plain_buf = (char *)kmalloc(buf_size, GFP_KERNEL);
		dev->plain_buf[0] = '\0';

		// register character device
		cdev_init(&dev->cdev, &devtanuki_fops);
		dev->cdev.owner = THIS_MODULE;
		result = cdev_add(&dev->cdev, devno, 1);

		if (result)
			goto fail;

		// procfs initialization
		sprintf(procfs_name_buf, "%s%d", PROCFS_NAME_PREFIX, i);
		entry = proc_create_data(procfs_name_buf, 0666, NULL,
					 &devtanuki_proc_fops, dev);
		if (entry == NULL) {
			printk(KERN_ALERT
			       "devtanuki procfs initialization failed: %s\n",
			       procfs_name_buf);
			return -EBUSY;
		}

		printk(KERN_INFO "devtanuki device: i=%d, procfs=%s\n", i,
		       procfs_name_buf);
	}

	printk(KERN_INFO "devtanuki module is loaded. major=%d, buf_size=%ld\n",
	       major, buf_size);
	return 0;

fail:

	printk(KERN_ALERT
	       "devtanuki module loading failed. major=%d, buf_size=%ld\n",
	       major, buf_size);
	return result;
}

static void __exit devtanuki_exit(void)
{
	dev_t dev = MKDEV(major, devtanuki_minor);
	unregister_chrdev_region(dev, nr_devs);

	// device structs cleanup
	for (int i = 0; i < nr_devs; i++) {
		struct devtanuki *dev = devtanuki_devs + i;
		// prefix + i (32 bit = around 10 characters in decimal) + '\0'
		char procfs_name_buf[sizeof(PROCFS_NAME_PREFIX) + 12];

		// delete character device
		cdev_del(&dev->cdev);

		// free device buffer
		kfree(dev->buf);
		kfree(dev->plain_buf);

		// procfs cleanup
		sprintf(procfs_name_buf, "%s%d", PROCFS_NAME_PREFIX, i);
		remove_proc_entry(procfs_name_buf, NULL);
	}
	kfree(devtanuki_devs);

	printk(KERN_INFO "devtanuki module is removed\n");
}

module_init(devtanuki_init);
module_exit(devtanuki_exit)
