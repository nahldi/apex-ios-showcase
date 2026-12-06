import { ActivityIndicator, FlatList, Pressable, StyleSheet, Text, View } from 'react-native';

export interface SessionMeta {
  id: string;
  title?: string;
  model?: string;
  provider?: string;
  streaming?: boolean;
}

export function Sessions({
  sessions,
  status,
  onOpen,
}: {
  sessions: SessionMeta[];
  status: string;
  onOpen: (id: string) => void;
}) {
  return (
    <View style={styles.root}>
      <View style={styles.header}>
        <Text style={styles.title}>Sessions</Text>
        <Text style={[styles.status, status === 'online' && styles.statusOnline]}>{status}</Text>
      </View>
      {status !== 'online' && sessions.length === 0 ? (
        <View style={styles.empty}>
          <ActivityIndicator color="#e0a33c" />
          <Text style={styles.emptyText}>Connecting to your desktop…</Text>
        </View>
      ) : (
        <FlatList
          data={sessions}
          keyExtractor={(item) => item.id}
          ItemSeparatorComponent={() => <View style={styles.sep} />}
          renderItem={({ item }) => (
            <Pressable style={styles.row} onPress={() => onOpen(item.id)}>
              <View style={styles.rowMain}>
                <Text style={styles.rowTitle} numberOfLines={1}>{item.title || 'Untitled session'}</Text>
                <Text style={styles.rowMeta}>{item.model || item.provider || ''}</Text>
              </View>
              {item.streaming ? <View style={styles.live} /> : null}
            </Pressable>
          )}
        />
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#100f0d' },
  header: { paddingHorizontal: 20, paddingTop: 8, paddingBottom: 14, flexDirection: 'row', alignItems: 'center', gap: 10 },
  title: { color: '#f5efe6', fontSize: 26, fontWeight: '700', flex: 1 },
  status: { color: '#8d867d', fontSize: 12, textTransform: 'uppercase', letterSpacing: 1 },
  statusOnline: { color: '#7fb069' },
  row: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: 20, paddingVertical: 14, gap: 12 },
  rowMain: { flex: 1, gap: 3 },
  rowTitle: { color: '#f5efe6', fontSize: 16 },
  rowMeta: { color: '#6f6a63', fontSize: 12 },
  live: { width: 8, height: 8, borderRadius: 4, backgroundColor: '#e0a33c' },
  sep: { height: 1, backgroundColor: '#1e1b17', marginLeft: 20 },
  empty: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 12 },
  emptyText: { color: '#8d867d', fontSize: 14 },
});
