# WebHashcat

WebHashcat coordinates password-recovery work across registered Hashcat nodes.

## Language

**Hashfile**:
An uploaded collection of target hashes and their format metadata. It is an input artifact that may later be transferred to an assigned **Node**.

**Cracking job**:
A request to run an attack against a **Hashfile** on one assigned **Node**, including the attack configuration and execution intent.

**Node**:
A registered Hashcat service that receives and executes **Cracking jobs**.

**Queued cracking job**:
A **Cracking job** accepted by WebHashcat but not yet uploaded to its assigned **Node**. It remains assigned to that node while waiting.

**Interrupted cracking job**:
A **Cracking job** that was running when its assigned **Node** became unavailable and can continue from Hashcat's last restore checkpoint.

**Expired cracking job**:
A **Cracking job** whose deadline passed before dispatch, resume, or active execution could complete.

**Start request**:
A persisted instruction to begin an uploaded **Cracking job** when its assigned **Node** is available. It is separate from the job's execution state.

**Retryable failure**:
A failure caused by temporary **Node** unavailability that permits automatic or manual redispatch.

**Node session missing**:
A **Cracking job** whose assigned **Node** no longer has the corresponding uploaded execution session. It is recorded for diagnosis; the user must create a new job manually.
