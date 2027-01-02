/*
 * net_xnu_agent.c: the network agents of XNU.  A program (configd, nesessionmanager, mDNSResponder, identityservicesd ...) opens the kernel control
 * "com.apple.net.netagent" (socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL), CTLIOCGINFO, connect) and registers agents on it: setsockopt or messages.  The kernel
 * sends it the triggers and assertions of NECP clients, lists the agents in path results, posts KEV_NETAGENT events and answers the interface agent ioctls
 * (XNU: network_agent.c, network_agent.h; APSL 2.0, read for the numbers only).  Nexus providers in user space
 * are told of the flows of NECP clients (request, close) and answer with the assigned results or group members; tokens are kept here until a client takes one.
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/filio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/poll.h>
#include <sys/selinfo.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/ucred.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_private.h>
#include <net/vnet.h>
#include <netinet/in.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "net_xnu.h"
#include "necp.h"

static MALLOC_DEFINE(M_NXNU_AG, "darwin_netagent", "darwinator network agents");

#define	AGENT_CONTROL_NAME	"com.apple.net.netagent"
#define	AGENT_CONTROL_ID	3		/* the number the Mac gave it; any number does */
#define	SYSPROTO_CONTROL_	2

#define	OPT_REGISTER		1
#define	OPT_UNREGISTER		2
#define	OPT_UPDATE		3
#define	OPT_ASSIGN_NEXUS	11
#define	OPT_USE_COUNT		16
#define	OPT_ASSIGN_GROUP	20
#define	OPT_ADD_TOKEN		21
#define	OPT_FLUSH_TOKENS	22
#define	OPT_TOKEN_COUNT		23
#define	OPT_TOKEN_LOW_WATER	24
#define	OPT_RESET_ERROR		27
#define	OPT_SESSION_MODE	28
#define	OPT_UNREGISTER_ALL	29

#define	MSG_FLAG_RESPONSE	1
#define	MSG_ERR_INTERNAL	1
#define	MSG_ERR_UNKNOWN_TYPE	2
#define	MSG_ERR_INVALID		3
#define	MSG_ERR_NOT_REGISTERED	4
#define	MSG_ERR_EXISTS		5
#define	MSG_ERR_CANNOT_ASSIGN	7
#define	MSG_TOKENS_NEEDED	25
#define	TOKEN_MAX		256
#define	ASSIGN_MAX		16384

#define	AGENT_FLAG_REGISTERED	0x1
#define	AGENT_FLAG_ACTIVE	0x2

#define	KEV_NETAGENT_SUBCLASS	9
#define	KEV_AGENT_REGISTERED	1
#define	KEV_AGENT_UNREGISTERED	2
#define	KEV_AGENT_UPDATED	3
#define	KEV_AGENT_INTERFACES	4

#define	AGENT_MAX_DATA		4096
#define	AGENT_MAX		512
#define	QUEUE_MAX		64

struct netagent {			/* 216 bytes and the data */
	uint8_t		uuid[16];
	char		domain[32], type[32], desc[128];
	uint32_t	flags, data_size;
};
CTASSERT(sizeof(struct netagent) == 216);

struct agent_msg {
	STAILQ_ENTRY(agent_msg)	link;
	size_t			len;
	uint8_t			data[];
};

struct agent_sock {
	STAILQ_HEAD(, agent_msg) q;
	u_int		qlen;
	struct selinfo	si;
	bool		connected, session_mode;
};

struct agent_token {
	STAILQ_ENTRY(agent_token) link;
	uint32_t		len;
	uint8_t			data[];
};

struct agent {
	LIST_ENTRY(agent)	link;
	STAILQ_HEAD(, agent_token) tokens;
	uint32_t		ntokens, low_water;
	time_t			asked;		/* TOKENS_NEEDED was sent, not again for 10 seconds */
	struct agent_sock	*owner;
	struct netagent		a;
	uint8_t			*data;
	uint32_t		generation;
	uint64_t		use_count;
};

struct agent_if {
	LIST_ENTRY(agent_if)	link;
	u_int			ifindex;
	uint8_t			uuid[16];
};

static LIST_HEAD(, agent) agents = LIST_HEAD_INITIALIZER(agents);
static LIST_HEAD(, agent_if) agent_ifs = LIST_HEAD_INITIALIZER(agent_ifs);
static struct mtx agent_mtx;
MTX_SYSINIT(nxnu_agent, &agent_mtx, "darwin netagent", MTX_DEF);
static uint32_t agent_generation = 1;
static u_int agent_count;
static struct fileops agent_fileops;

static struct agent *
agent_find(const uint8_t *uuid)
{
	struct agent *g;

	mtx_assert(&agent_mtx, MA_OWNED);
	LIST_FOREACH(g, &agents, link)
		if (memcmp(g->a.uuid, uuid, 16) == 0)
			return (g);
	return (NULL);
}

/* after a change of the registry: the event sockets and the NECP clients */
static void
agent_changed(uint32_t code, const uint8_t *uuid)
{
	nxnu_kev_post(1 /* KEV_NETWORK_CLASS */, KEV_NETAGENT_SUBCLASS, code, uuid, 16);
	darwin_necp_path_update();
}

static void
agent_enqueue(struct agent_sock *s, const void *hdr, size_t hlen, const void *body, size_t blen)
{
	struct agent_msg *m;

	mtx_assert(&agent_mtx, MA_OWNED);
	if (s->qlen >= QUEUE_MAX || (m = malloc(sizeof(*m) + hlen + blen, M_NXNU_AG, M_NOWAIT)) == NULL)
		return;
	m->len = hlen + blen;
	memcpy(m->data, hdr, hlen);
	if (blen > 0)
		memcpy(m->data + hlen, body, blen);
	STAILQ_INSERT_TAIL(&s->q, m, link);
	s->qlen++;
	selwakeup(&s->si);
	KNOTE_LOCKED(&s->si.si_note, 0);
	wakeup(s);
}

/* netagent_message_header (16) or, in session mode, netagent_session_message_header (32) */
static size_t
agent_header(uint8_t *h, const struct agent_sock *s, uint8_t type, uint8_t flags, uint32_t id, uint32_t err, const uint8_t *uuid, uint32_t plen)
{
	size_t n = s->session_mode ? 32 : 16;

	memset(h, 0, 32);
	h[0] = type;
	h[1] = flags;
	memcpy(h + 4, &id, 4);
	memcpy(h + 8, &err, 4);
	if (s->session_mode) {
		if (uuid != NULL)
			memcpy(h + 12, uuid, 16);
		memcpy(h + 28, &plen, 4);
	} else
		memcpy(h + 12, &plen, 4);
	return (n);
}

/* a message of the kernel to the agent's owner: the client's (or flow's) id, and for some types more bytes */
int
necp_agent_message(const uint8_t *uuid, const uint8_t *client, uint8_t type, const void *extra, uint32_t elen)
{
	struct agent *g;
	uint8_t h[32], *body;
	size_t n;

	if ((body = malloc(16 + (size_t)elen, M_NXNU_AG, M_NOWAIT)) == NULL)
		return (ENOMEM);
	memcpy(body, client, 16);
	if (elen > 0)
		memcpy(body + 16, extra, elen);
	mtx_lock(&agent_mtx);
	if ((g = agent_find(uuid)) == NULL) {
		mtx_unlock(&agent_mtx);
		free(body, M_NXNU_AG);
		return (ENOENT);
	}
	n = agent_header(h, g->owner, type, 0, 0, 0, uuid, 16 + elen);
	agent_enqueue(g->owner, h, n, body, 16 + (size_t)elen);
	mtx_unlock(&agent_mtx);
	free(body, M_NXNU_AG);
	return (0);
}

static void
tokens_free(struct agent *g)
{
	struct agent_token *t;

	while ((t = STAILQ_FIRST(&g->tokens)) != NULL) {
		STAILQ_REMOVE_HEAD(&g->tokens, link);
		free(t, M_NXNU_AG);
	}
	g->ntokens = 0;
}

static void
tokens_needed(struct agent *g)
{
	uint8_t h[32];
	size_t n = agent_header(h, g->owner, MSG_TOKENS_NEEDED, 0, 0, 0, g->a.uuid, 0);

	agent_enqueue(g->owner, h, n, NULL, 0);
}

/* NECP_CLIENT_ACTION_ACQUIRE_AGENT_TOKEN: the oldest token, once */
int
necp_agent_token(const uint8_t *uuid, void *uaddr, uint32_t size, uint32_t *len)
{
	struct agent_token *t = NULL;
	struct agent *g;
	int error = 0;

	mtx_lock(&agent_mtx);
	if ((g = agent_find(uuid)) == NULL)
		error = ENOENT;
	else if ((t = STAILQ_FIRST(&g->tokens)) == NULL) {
		if (g->low_water != 0 && time_uptime >= g->asked) {
			tokens_needed(g);
			g->asked = time_uptime + 10;
		}
		error = DARWIN_ERRNO_RAW + 96;		/* ENODATA */
	} else if (size < t->len) {
		error = EMSGSIZE;
		t = NULL;
	} else {
		STAILQ_REMOVE_HEAD(&g->tokens, link);
		if (--g->ntokens < g->low_water)
			tokens_needed(g);
	}
	mtx_unlock(&agent_mtx);
	if (error == 0 && (error = copyout(t->data, uaddr, t->len)) == 0)
		*len = t->len;
	free(t, M_NXNU_AG);
	return (error);
}

bool
necp_agent_lookup(const uint8_t *uuid, struct necp_agent_type *type, uint32_t *flags, uint32_t *generation)
{
	struct agent *g;

	mtx_lock(&agent_mtx);
	if ((g = agent_find(uuid)) != NULL) {
		if (type != NULL) {
			memcpy(type->domain, g->a.domain, sizeof(type->domain));
			memcpy(type->type, g->a.type, sizeof(type->type));
		}
		if (flags != NULL)
			*flags = g->a.flags;
		if (generation != NULL)
			*generation = g->generation;
	}
	mtx_unlock(&agent_mtx);
	return (g != NULL);
}

int
necp_agent_interface(u_int ifindex, uint8_t (*uuids)[16], int max)
{
	struct agent_if *i;
	int n = 0;

	mtx_lock(&agent_mtx);
	LIST_FOREACH(i, &agent_ifs, link)
		if (i->ifindex == ifindex && n < max)
			memcpy(uuids[n++], i->uuid, 16);
	mtx_unlock(&agent_mtx);
	return (n);
}

/* the agent with its data into a kernel buffer (NECP_CLIENT_ACTION_COPY_AGENT) */
int
necp_agent_copy(const uint8_t *uuid, void *buf, uint32_t size, uint32_t *len)
{
	struct agent *g;
	int error = 0;

	mtx_lock(&agent_mtx);
	if ((g = agent_find(uuid)) == NULL)
		error = ENOENT;
	else if (size < sizeof(g->a) + g->a.data_size)
		error = EINVAL;
	else {
		memcpy(buf, &g->a, sizeof(g->a));
		if (g->a.data_size > 0)
			memcpy((char *)buf + sizeof(g->a), g->data, g->a.data_size);
		*len = sizeof(g->a) + g->a.data_size;
	}
	mtx_unlock(&agent_mtx);
	return (error);
}

int
necp_agent_use(const uint8_t *uuid, uint64_t *count)
{
	struct agent *g;

	mtx_lock(&agent_mtx);
	if ((g = agent_find(uuid)) != NULL)
		*count = g->use_count++;
	mtx_unlock(&agent_mtx);
	return (g != NULL ? 0 : ENOENT);
}

/* ---- registration ---- */

/* buf: struct netagent and its data, len bytes */
static int
agent_register(struct agent_sock *s, const uint8_t *buf, size_t len, bool update)
{
	const struct netagent *in = (const struct netagent *)buf;
	struct agent *g, *o, *new = NULL;
	uint8_t *data = NULL, *old = NULL, uuid[16];
	int error = 0;

	if (len < sizeof(*in) || in->data_size > AGENT_MAX_DATA || len < sizeof(*in) + in->data_size)
		return (EINVAL);
	if (in->data_size > 0) {
		data = malloc(in->data_size, M_NXNU_AG, M_WAITOK);
		memcpy(data, buf + sizeof(*in), in->data_size);
	}
	if (!update)
		new = malloc(sizeof(*new), M_NXNU_AG, M_WAITOK | M_ZERO);
	mtx_lock(&agent_mtx);
	g = agent_find(in->uuid);
	if (update) {
		if (g == NULL || g->owner != s)
			error = ENOENT;
		else {
			uint32_t keep = g->a.flags & AGENT_FLAG_REGISTERED;

			old = g->data;
			g->a = *in;
			g->a.flags |= keep;
			g->data = data;
			g->generation = agent_generation++;
			data = NULL;
		}
	} else {
		LIST_FOREACH(o, &agents, link)
			if (o->owner == s)
				break;
		if (o != NULL && !s->session_mode)
			error = EINVAL;		/* one agent per control socket */
		else if (g != NULL)
			error = EEXIST;
		else if (agent_count >= AGENT_MAX)
			error = ENOMEM;
		else {
			new->a = *in;
			new->a.flags |= AGENT_FLAG_REGISTERED;
			new->data = data;
			new->owner = s;
			STAILQ_INIT(&new->tokens);
			new->generation = agent_generation++;
			LIST_INSERT_HEAD(&agents, new, link);
			agent_count++;
			new = NULL;
			data = NULL;
		}
	}
	memcpy(uuid, in->uuid, 16);
	mtx_unlock(&agent_mtx);
	free(new, M_NXNU_AG);
	free(data, M_NXNU_AG);
	free(old, M_NXNU_AG);
	if (error == 0)
		agent_changed(update ? KEV_AGENT_UPDATED : KEV_AGENT_REGISTERED, uuid);
	return (error);
}

/* the agents of one socket (all, or the one with this uuid) */
static int
agent_unregister(struct agent_sock *s, const uint8_t *uuid)
{
	struct agent *g;
	uint8_t id[16];
	int n = 0;

	for (;;) {
		mtx_lock(&agent_mtx);
		LIST_FOREACH(g, &agents, link)
			if (g->owner == s && (uuid == NULL || memcmp(g->a.uuid, uuid, 16) == 0))
				break;
		if (g != NULL) {
			LIST_REMOVE(g, link);
			agent_count--;
			memcpy(id, g->a.uuid, 16);
		}
		mtx_unlock(&agent_mtx);
		if (g == NULL)
			break;
		tokens_free(g);
		free(g->data, M_NXNU_AG);
		free(g, M_NXNU_AG);
		agent_changed(KEV_AGENT_UNREGISTERED, id);
		n++;
	}
	return (n > 0 ? 0 : ENOENT);
}

static int
agent_use_count(struct agent_sock *s, uint64_t *v, bool set)
{
	struct agent *g;

	mtx_lock(&agent_mtx);
	LIST_FOREACH(g, &agents, link)
		if (g->owner == s)
			break;
	if (g != NULL) {
		if (set)
			g->use_count = *v;
		else
			*v = g->use_count;
	}
	mtx_unlock(&agent_mtx);
	return (g != NULL ? 0 : ENOENT);
}

/*
 * The options that act on one agent of the socket (assign, tokens): in session mode the value starts with the agent's uuid.  b is the value (len bytes), and for
 * the ones that are read (count, low water) the four bytes after the uuid are filled in.
 */
static int
agent_option(struct agent_sock *s, int name, uint8_t *b, uint32_t len, bool set)
{
	uint32_t off = s->session_mode ? 16 : 0, v;
	struct agent_token *t = NULL;
	struct agent *g;
	uint8_t uuid[16];
	int error = 0;

	if (len < off)
		return (EINVAL);
	if (name == OPT_ADD_TOKEN) {
		if (len - off == 0 || len - off > AGENT_MAX_DATA)
			return (EINVAL);
		t = malloc(sizeof(*t) + len - off, M_NXNU_AG, M_WAITOK);
		t->len = len - off;
		memcpy(t->data, b + off, t->len);
	}
	mtx_lock(&agent_mtx);
	LIST_FOREACH(g, &agents, link)
		if (g->owner == s && (off == 0 || memcmp(g->a.uuid, b, 16) == 0))
			break;
	if (g == NULL)
		error = ENOENT;
	else if (name == OPT_ADD_TOKEN) {
		if (g->ntokens >= TOKEN_MAX)
			error = EINVAL;
		else {
			STAILQ_INSERT_TAIL(&g->tokens, t, link);
			g->ntokens++;
			g->asked = 0;
			t = NULL;
		}
	} else if (name == OPT_FLUSH_TOKENS) {
		if (off != 0 && len != 16)
			error = EINVAL;
		else
			tokens_free(g);
	} else if (name == OPT_TOKEN_COUNT || name == OPT_TOKEN_LOW_WATER) {
		if (len != off + 4)
			error = EINVAL;
		else if (set && name == OPT_TOKEN_LOW_WATER)
			memcpy(&g->low_water, b + off, 4);
		else if (!set) {
			v = name == OPT_TOKEN_COUNT ? g->ntokens : g->low_water;
			memcpy(b + off, &v, 4);
		} else
			error = ENOPROTOOPT;
	} else {				/* assign: uuid of the client or flow, then the results */
		memcpy(uuid, g->a.uuid, 16);
	}
	mtx_unlock(&agent_mtx);
	free(t, M_NXNU_AG);
	if (error == 0 && (name == OPT_ASSIGN_NEXUS || name == OPT_ASSIGN_GROUP)) {
		if (len < off + 16)
			return (EINVAL);
		error = name == OPT_ASSIGN_NEXUS ? necp_assign_result(uuid, b + off, b + off + 16, len - off - 16) :
		    necp_assign_group(b + off, b + off + 16, len - off - 16);
	}
	return (error);
}

/* ---- the control socket ---- */

#define	UTUN_CONTROL_NAME	"com.apple.net.utun_control"	/* net_xnu_utun.c */
#define	UTUN_CONTROL_ID		(AGENT_CONTROL_ID + 1)

static void agent_free(struct agent_sock *s);

static struct agent_sock *
agent_sock_of(struct thread *td, int fd, struct file **fpp)
{
	cap_rights_t rights;
	struct file *fp;

	if (fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp) != 0)
		return (NULL);
	if (fp->f_ops != &agent_fileops) {
		fdrop(fp, td);
		return (NULL);
	}
	*fpp = fp;
	return (fp->f_data);
}

bool
nxnu_is_agent(struct thread *td, int fd)
{
	struct file *fp;

	if (agent_sock_of(td, fd, &fp) == NULL)
		return (false);
	fdrop(fp, td);
	return (true);
}

/* connect(fd, struct sockaddr_ctl): sc_len, sc_family, ss_sysaddr, sc_id, sc_unit, sc_reserved[5] */
int
nxnu_agent_connect(struct thread *td, int fd, const void *uaddr, uint32_t len)
{
	struct agent_sock *s;
	struct file *fp;
	uint32_t a[8];
	int error;

	if ((s = agent_sock_of(td, fd, &fp)) == NULL)
		return (EBADF);
	if (len < sizeof(a) || (error = copyin(uaddr, a, sizeof(a))) != 0)
		error = EINVAL;
	else if (a[1] == UTUN_CONTROL_ID && !s->connected) {
		/* the socket becomes the tunnel's file; this record is not needed any more */
		if ((error = nxnu_utun_connect(td, fp, a[2])) == 0)
			agent_free(s);
	} else if (a[1] != AGENT_CONTROL_ID)
		error = ENOENT;
	else if (td->td_ucred->cr_uid != 0)
		error = EPERM;			/* CTL_FLAG_PRIVILEGED */
	else if (s->connected)
		error = EISCONN;
	else
		s->connected = true;
	fdrop(fp, td);
	return (error);
}

int
nxnu_agent_sockopt(struct thread *td, int fd, int level, int name, void *uval, uint32_t len, void *ulen, bool set)
{
	struct agent_sock *s;
	struct file *fp;
	uint8_t *b = NULL;
	uint64_t v = 0;
	int error = 0;

	if ((s = agent_sock_of(td, fd, &fp)) == NULL)
		return (EBADF);
	if (level != SYSPROTO_CONTROL_) {		/* buffer sizes and the like */
		uint32_t zero = 0;

		if (!set && (error = copyin(ulen, &len, 4)) == 0 && (error = copyout(&zero, uval, MIN(len, 4))) == 0) {
			len = MIN(len, 4);
			error = copyout(&len, ulen, 4);
		}
		goto out;
	}
	if (!s->connected) {
		error = ENOTCONN;
		goto out;
	}
	if (!set && (name == OPT_TOKEN_COUNT || name == OPT_TOKEN_LOW_WATER)) {
		uint8_t o[20] = { 0 };

		if ((error = copyin(ulen, &len, 4)) == 0 && len > sizeof(o))
			error = EINVAL;
		if (error == 0 && (error = copyin(uval, o, len)) == 0 && (error = agent_option(s, name, o, len, false)) == 0)
			error = copyout(o, uval, len);
		goto out;
	}
	if (!set) {
		if (name != OPT_USE_COUNT) {
			error = ENOPROTOOPT;
			goto out;
		}
		if ((error = copyin(ulen, &len, 4)) == 0 && len < 8)
			error = EINVAL;
		if (error == 0 && (error = agent_use_count(s, &v, false)) == 0 && (error = copyout(&v, uval, 8)) == 0) {
			len = 8;
			error = copyout(&len, ulen, 4);
		}
		goto out;
	}
	if (len > ASSIGN_MAX) {
		error = EINVAL;
		goto out;
	}
	b = malloc(len + 1, M_NXNU_AG, M_WAITOK | M_ZERO);
	if (len > 0 && (error = copyin(uval, b, len)) != 0)
		goto out;
	switch (name) {
	case OPT_REGISTER:
		error = agent_register(s, b, len, false);
		break;
	case OPT_UPDATE:
		error = agent_register(s, b, len, true);
		break;
	case OPT_UNREGISTER:
		error = agent_unregister(s, s->session_mode && len >= 16 ? b : NULL);
		break;
	case OPT_UNREGISTER_ALL:
		error = s->session_mode ? (agent_unregister(s, NULL), 0) : EINVAL;
		break;
	case OPT_SESSION_MODE:
		s->session_mode = true;
		break;
	case OPT_USE_COUNT:
		if (len < 8)
			error = EINVAL;
		else {
			memcpy(&v, b, 8);
			error = agent_use_count(s, &v, true);
		}
		break;
	case OPT_RESET_ERROR:
		break;
	case OPT_ASSIGN_NEXUS:
	case OPT_ASSIGN_GROUP:
	case OPT_ADD_TOKEN:
	case OPT_FLUSH_TOKENS:
	case OPT_TOKEN_LOW_WATER:
		error = agent_option(s, name, b, len, true);
		break;
	default:
		error = ENOPROTOOPT;
		break;
	}
out:
	free(b, M_NXNU_AG);
	fdrop(fp, td);
	return (error);
}

/* a message of the program: REGISTER, UNREGISTER, UPDATE; answered with a response or an error message */
static int
agent_write(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct agent_sock *s = fp->f_data;
	uint8_t *b, h[32];
	uint32_t id, err = 0;
	size_t len = uio->uio_resid, n;
	int error, e = 0;

	if (!s->connected)
		return (ENOTCONN);
	if (len < 16 || len > 16 + ASSIGN_MAX)
		return (EINVAL);
	b = malloc(len, M_NXNU_AG, M_WAITOK);
	if ((error = uiomove(b, len, uio)) != 0) {
		free(b, M_NXNU_AG);
		return (error);
	}
	memcpy(&id, b + 4, 4);
	switch (b[0]) {
	case OPT_REGISTER:
	case OPT_UPDATE:
		if (s->session_mode)
			err = MSG_ERR_INVALID;
		else if ((e = agent_register(s, b + 16, len - 16, b[0] == OPT_UPDATE)) != 0)
			err = e == EEXIST ? MSG_ERR_EXISTS : e == ENOENT ? MSG_ERR_NOT_REGISTERED : e == EINVAL ? MSG_ERR_INVALID : MSG_ERR_INTERNAL;
		break;
	case OPT_UNREGISTER:
		if (agent_unregister(s, NULL) != 0)
			err = MSG_ERR_NOT_REGISTERED;
		break;
	case OPT_ASSIGN_NEXUS:
		if (s->session_mode || len < 32)
			err = MSG_ERR_INVALID;
		else if (agent_option(s, OPT_ASSIGN_NEXUS, b + 16, len - 16, true) != 0)
			err = MSG_ERR_CANNOT_ASSIGN;
		break;
	default:
		err = MSG_ERR_UNKNOWN_TYPE;
		break;
	}
	mtx_lock(&agent_mtx);
	n = agent_header(h, s, b[0], MSG_FLAG_RESPONSE, id, err, NULL, 0);
	agent_enqueue(s, h, n, NULL, 0);
	mtx_unlock(&agent_mtx);
	free(b, M_NXNU_AG);
	return (0);
}

static int
agent_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct agent_sock *s = fp->f_data;
	struct agent_msg *m;
	int error;

	mtx_lock(&agent_mtx);
	while ((m = STAILQ_FIRST(&s->q)) == NULL) {
		if ((fp->f_flag & FNONBLOCK) != 0 || (flags & O_NONBLOCK) != 0) {
			mtx_unlock(&agent_mtx);
			return (EWOULDBLOCK);
		}
		if ((error = msleep(s, &agent_mtx, PCATCH | PSOCK, "agentrd", 0)) != 0) {
			mtx_unlock(&agent_mtx);
			return (error);
		}
	}
	STAILQ_REMOVE_HEAD(&s->q, link);
	s->qlen--;
	mtx_unlock(&agent_mtx);
	error = uiomove(m->data, MIN(m->len, (size_t)uio->uio_resid), uio);
	free(m, M_NXNU_AG);
	return (error);
}

static int
agent_ioctl(struct file *fp, u_long com, void *data, struct ucred *cred, struct thread *td)
{
	struct agent_sock *s = fp->f_data;

	if (com == _IOWR('N', 3, char[100])) {		/* CTLIOCGINFO: struct ctl_info { u32 ctl_id; char ctl_name[96] } */
		char *name = (char *)data + 4;
		uint32_t id = AGENT_CONTROL_ID;

		if (strncmp(name, UTUN_CONTROL_NAME, 96) == 0)
			id = UTUN_CONTROL_ID;
		else if (strncmp(name, AGENT_CONTROL_NAME, 96) != 0)
			return (ENOENT);
		memcpy(data, &id, 4);
		return (0);
	}
	switch (com) {
	case FIONBIO:
	case FIOASYNC:
		return (0);
	case FIONREAD: {
		struct agent_msg *m;

		mtx_lock(&agent_mtx);
		m = STAILQ_FIRST(&s->q);
		*(int *)data = m != NULL ? (int)m->len : 0;
		mtx_unlock(&agent_mtx);
		return (0);
	}
	}
	return (ENOTTY);
}

static int
agent_poll(struct file *fp, int events, struct ucred *cred, struct thread *td)
{
	struct agent_sock *s = fp->f_data;
	int r = events & (POLLOUT | POLLWRNORM);

	mtx_lock(&agent_mtx);
	if ((events & (POLLIN | POLLRDNORM)) != 0) {
		if (!STAILQ_EMPTY(&s->q))
			r |= events & (POLLIN | POLLRDNORM);
		else
			selrecord(td, &s->si);
	}
	mtx_unlock(&agent_mtx);
	return (r);
}

static void
agent_kqdetach(struct knote *kn)
{
	struct agent_sock *s = kn->kn_hook;

	knlist_remove(&s->si.si_note, kn, 0);
}

static int
agent_kqread(struct knote *kn, long hint)
{
	struct agent_sock *s = kn->kn_hook;
	struct agent_msg *m = STAILQ_FIRST(&s->q);

	kn->kn_data = m != NULL ? m->len : 0;
	return (m != NULL);
}

static const struct filterops agent_filtops = {
	.f_isfd = 1,
	.f_detach = agent_kqdetach,
	.f_event = agent_kqread,
};

static int
agent_kqfilter(struct file *fp, struct knote *kn)
{
	struct agent_sock *s = fp->f_data;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &agent_filtops;
	kn->kn_hook = s;
	knlist_add(&s->si.si_note, kn, 0);
	return (0);
}

static int
agent_close(struct file *fp, struct thread *td)
{
	agent_free(fp->f_data);
	fp->f_ops = &badfileops;
	return (0);
}

static void
agent_free(struct agent_sock *s)
{
	struct agent_msg *m;

	(void)agent_unregister(s, NULL);
	while ((m = STAILQ_FIRST(&s->q)) != NULL) {
		STAILQ_REMOVE_HEAD(&s->q, link);
		free(m, M_NXNU_AG);
	}
	seldrain(&s->si);
	knlist_clear(&s->si.si_note, 0);
	knlist_destroy(&s->si.si_note);
	free(s, M_NXNU_AG);
}

static int
agent_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{
	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFSOCK | 0600;
	return (0);
}

static int
agent_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{
	kif->kf_type = KF_TYPE_UNKNOWN;
	return (0);
}

static int
agent_truncate(struct file *fp, off_t length, struct ucred *cred, struct thread *td)
{
	return (EINVAL);
}

static struct fileops agent_fileops = {
	.fo_read = agent_read,
	.fo_write = agent_write,
	.fo_truncate = agent_truncate,
	.fo_ioctl = agent_ioctl,
	.fo_poll = agent_poll,
	.fo_kqfilter = agent_kqfilter,
	.fo_stat = agent_stat,
	.fo_close = agent_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = agent_kinfo,
};

/* socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) */
int
nxnu_agent_socket(struct thread *td)
{
	struct agent_sock *s;
	struct file *fp;
	int error, fd;

	if ((error = falloc(td, &fp, &fd, 0)) != 0)
		return (error);
	s = malloc(sizeof(*s), M_NXNU_AG, M_WAITOK | M_ZERO);
	STAILQ_INIT(&s->q);
	knlist_init_mtx(&s->si.si_note, &agent_mtx);
	finit(fp, FREAD | FWRITE, DTYPE_NONE, s, &agent_fileops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	return (0);
}

/* ---- the interface requests (group 'i'): 165 add, 166 delete, 167 list of an interface, 168 data of one agent, 190 dump ---- */

static u_int
agent_ifindex(const char *name)
{
	struct epoch_tracker et;
	struct ifnet *ifp;
	char n[IFNAMSIZ] = { 0 };
	u_int ix = 0;

	memcpy(n, name, IFNAMSIZ - 1);
	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
		if (strcmp(ifp->if_xname, n) == 0)
			ix = ifp->if_index;
	NET_EPOCH_EXIT(et);
	return (ix);
}

int
nxnu_agent_ioctl(struct thread *td, u_long com, void *uaddr, bool *handled)
{
	u_long op = com & 0xff, len = IOCPARM_LEN(com);
	int error = 0;

	*handled = false;
	if ((op != 165 && op != 166 && op != 167 && op != 168 && op != 190) || !(len == 32 || len == 224 || len == 16))
		return (0);
	if (op == 190 && len != 16)
		return (0);
	if (op != 190 && len == 16)
		return (0);
	if ((op == 168) != (len == 224))
		return (0);
	*handled = true;
	if (op == 165 || op == 166) {		/* struct if_agentidreq { char name[16]; uuid_t uuid } */
		struct { char name[16]; uint8_t uuid[16]; } r;
		struct agent_if *i, *new;

		if ((error = copyin(uaddr, &r, sizeof(r))) != 0)
			return (error);
		if (td->td_ucred->cr_uid != 0)
			return (EPERM);
		u_int ix = agent_ifindex(r.name);

		if (ix == 0)
			return (ENXIO);
		new = malloc(sizeof(*new), M_NXNU_AG, M_WAITOK | M_ZERO);
		new->ifindex = ix;
		memcpy(new->uuid, r.uuid, 16);
		mtx_lock(&agent_mtx);
		LIST_FOREACH(i, &agent_ifs, link)
			if (i->ifindex == ix && memcmp(i->uuid, r.uuid, 16) == 0)
				break;
		if (op == 165) {
			if (i == NULL) {
				LIST_INSERT_HEAD(&agent_ifs, new, link);
				new = NULL;
			}
		} else if (i != NULL)
			LIST_REMOVE(i, link);
		else
			error = ENOENT;
		mtx_unlock(&agent_mtx);
		if (op == 166)
			free(i, M_NXNU_AG);
		free(new, M_NXNU_AG);
		if (error == 0)
			agent_changed(KEV_AGENT_INTERFACES, r.uuid);
		return (error);
	}
	if (op == 167) {			/* struct if_agentidsreq { char name[16]; u32 count; u32 pad; u64 uuids } */
		struct { char name[16]; uint32_t count, pad; uint64_t uuids; } r;
		uint8_t ids[32][16];
		int n;

		if ((error = copyin(uaddr, &r, sizeof(r))) != 0)
			return (error);
		u_int ix = agent_ifindex(r.name);

		if (ix == 0)
			return (ENXIO);
		n = necp_agent_interface(ix, ids, nitems(ids));
		if (r.count == 0 || r.uuids == 0)
			r.count = n;
		else {
			r.count = MIN((uint32_t)n, r.count);
			if (r.count > 0 && (error = copyout(ids, (void *)(uintptr_t)r.uuids, r.count * 16)) != 0)
				return (error);
		}
		return (copyout(&r, uaddr, sizeof(r)));
	}
	if (op == 168) {			/* struct netagent_req: struct netagent with a pointer for the data */
		struct { struct netagent a; uint64_t data; } r;
		struct agent *g;
		uint8_t *d = NULL;
		uint32_t n = 0, want;

		if ((error = copyin(uaddr, &r, sizeof(r))) != 0)
			return (error);
		want = r.a.data_size;
		d = malloc(AGENT_MAX_DATA, M_NXNU_AG, M_WAITOK);
		mtx_lock(&agent_mtx);
		if ((g = agent_find(r.a.uuid)) == NULL)
			error = ENOENT;
		else {
			r.a = g->a;
			n = g->a.data_size;
			if (n > 0)
				memcpy(d, g->data, n);
		}
		mtx_unlock(&agent_mtx);
		if (error == 0 && want != 0) {
			if (r.data == 0 || want != n)
				error = EINVAL;
			else
				error = copyout(d, (void *)(uintptr_t)r.data, n);
		}
		free(d, M_NXNU_AG);
		return (error != 0 ? error : copyout(&r, uaddr, sizeof(r)));
	}
	{					/* 190: struct netagentlist_req { u32 data_size; u32 pad; u64 data }: every agent, struct netagent and data */
		struct { uint32_t size, pad; uint64_t data; } r;
		struct agent *g;
		uint8_t *b;
		uint32_t n = 0;
		const uint32_t cap = 128 * 1024;

		if (td->td_ucred->cr_uid != 0)
			return (EINVAL);
		if ((error = copyin(uaddr, &r, sizeof(r))) != 0)
			return (error);
		b = malloc(cap, M_NXNU_AG, M_WAITOK);
		mtx_lock(&agent_mtx);
		LIST_FOREACH(g, &agents, link)
			if (n + sizeof(g->a) + g->a.data_size <= cap) {
				memcpy(b + n, &g->a, sizeof(g->a));
				if (g->a.data_size > 0)
					memcpy(b + n + sizeof(g->a), g->data, g->a.data_size);
				n += sizeof(g->a) + g->a.data_size;
			}
		mtx_unlock(&agent_mtx);
		if (r.size == 0) {
			r.size = n;
			error = copyout(&r, uaddr, sizeof(r));
		} else if (r.data == 0 || r.size != n)
			error = EINVAL;
		else
			error = copyout(b, (void *)(uintptr_t)r.data, n);
		free(b, M_NXNU_AG);
		return (error);
	}
}

/* an interface goes: its agent ids too */
void
nxnu_agent_departed(u_int ifindex)
{
	struct agent_if *i, *t;

	mtx_lock(&agent_mtx);
	LIST_FOREACH_SAFE(i, &agent_ifs, link, t)
		if (i->ifindex == ifindex) {
			LIST_REMOVE(i, link);
			free(i, M_NXNU_AG);
		}
	mtx_unlock(&agent_mtx);
}

void
nxnu_agent_fini(void)
{
	struct agent_if *i;

	while ((i = LIST_FIRST(&agent_ifs)) != NULL) {
		LIST_REMOVE(i, link);
		free(i, M_NXNU_AG);
	}
}
