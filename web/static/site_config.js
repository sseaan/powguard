// 表单以秒编辑，API 和数据库都使用整数毫秒。
export function toMillis(seconds) {
  return Math.round(Number(seconds) * 1000);
}

// 字段是标量或有序的来源列表，空列表与数据库 null 等价。
export function changedFields(before, after) {
  return Object.fromEntries(Object.entries(after).filter(([key, value]) => {
    const old = before[key];
    if (Array.isArray(value)) {
      return value.length !== (old?.length ?? 0) || value.some((item, i) => item !== old[i]);
    }
    return old !== value;
  }));
}
